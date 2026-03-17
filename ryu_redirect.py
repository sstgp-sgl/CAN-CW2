from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp
from ryu.lib.packet import ether_types

class RyuRedirect(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(RyuRedirect, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        
        # [Configuration] Host info, must match networkTopo.py
        self.host_info = {
            'client':  {'ip': '10.0.1.5', 'mac': '00:00:00:00:00:03'},
            'server1': {'ip': '10.0.1.2', 'mac': '00:00:00:00:00:01'}, # Fake destination
            'server2': {'ip': '10.0.1.3', 'mac': '00:00:00:00:00:02'}, # Real destination
        }

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Install Table-miss flow entry"""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions, idle_timeout=0)

    def add_flow(self, datapath, priority, match, actions, idle_timeout=5, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                    priority=priority, match=match,
                                    instructions=inst, idle_timeout=idle_timeout)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                    match=match, instructions=inst, 
                                    idle_timeout=idle_timeout)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']
        dpid = datapath.id

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        
        if not eth or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst_mac = eth.dst
        src_mac = eth.src
        
        # Basic MAC address learning
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src_mac] = in_port
        
        # Parse L3/L4 protocols
        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        
        # =================================================================================
        # Task 5.1: TCP Redirection Logic Experiment Area
        # =================================================================================
        
        if ipv4_pkt and tcp_pkt:
            
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            # [Mode 1: Reactive] - Current Status: ACTIVE
            # Experiment Step 1: Run with this mode. Expected latency is slightly higher than Forwarding.
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            
            # 1. Intercept Forward Path (Client -> Server1)
            if (ipv4_pkt.src == self.host_info['client']['ip'] and 
                ipv4_pkt.dst == self.host_info['server1']['ip']):
                
                self.logger.info("Mode 1 [Reactive]: Client -> Server1 (Installing Forward Rule ONLY)")
                
                server2_mac = self.host_info['server2']['mac']
                out_port = self.mac_to_port[dpid].get(server2_mac, ofproto.OFPP_FLOOD)

                # Install Forward Rule ONLY: Modify dst IP/MAC to Server2
                match_fwd = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                            ipv4_src=self.host_info['client']['ip'],
                                            ipv4_dst=self.host_info['server1']['ip'],
                                            ip_proto=6, tcp_dst=tcp_pkt.dst_port)
                
                actions_fwd = [parser.OFPActionSetField(eth_dst=server2_mac),
                               parser.OFPActionSetField(ipv4_dst=self.host_info['server2']['ip']),
                               parser.OFPActionOutput(out_port)]
                
                self.add_flow(datapath, 10, match_fwd, actions_fwd, idle_timeout=5)

                # Forward immediately
                data = None
                if msg.buffer_id == ofproto.OFP_NO_BUFFER: data = msg.data
                out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                          in_port=in_port, actions=actions_fwd, data=data)
                datapath.send_msg(out)
                return

            # 2. Intercept Return Path (Server2 -> Client)
            # Since the return rule is not pre-installed, Server2's SYN-ACK reply triggers a Packet-In
            elif (ipv4_pkt.src == self.host_info['server2']['ip'] and 
                  ipv4_pkt.dst == self.host_info['client']['ip']):
                
                self.logger.info("Mode 1 [Reactive]: Server2 -> Client (Installing Return Rule)")
                
                client_mac = self.host_info['client']['mac']
                out_port = self.mac_to_port[dpid].get(client_mac, ofproto.OFPP_FLOOD)

                # Install Return Rule: Modify src IP/MAC to Server1 (Spoof Client)
                match_back = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                             ipv4_src=self.host_info['server2']['ip'],
                                             ipv4_dst=self.host_info['client']['ip'],
                                             ip_proto=6, tcp_src=tcp_pkt.src_port)
                
                actions_back = [parser.OFPActionSetField(eth_src=self.host_info['server1']['mac']),
                                parser.OFPActionSetField(ipv4_src=self.host_info['server1']['ip']),
                                parser.OFPActionOutput(out_port)]
                
                self.add_flow(datapath, 10, match_back, actions_back, idle_timeout=5)

                # Forward immediately
                data = None
                if msg.buffer_id == ofproto.OFP_NO_BUFFER: data = msg.data
                out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                          in_port=in_port, actions=actions_back, data=data)
                datapath.send_msg(out)
                return

            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            # [Mode 1 Ends]
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>


            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            # [Mode 2: Bi-directional] - Current Status: COMMENTED OUT
            # Experiment Step 2: Comment out Mode 1 above and uncomment the code below. Expected lowest latency.
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            '''
            if (ipv4_pkt.src == self.host_info['client']['ip'] and 
                ipv4_pkt.dst == self.host_info['server1']['ip']):
                
                self.logger.info("Mode 2 [Bi-directional]: Client -> Server1 (Installing BOTH Rules)")
                
                server2_mac = self.host_info['server2']['mac']
                client_mac = self.host_info['client']['mac']
                
                # Find ports
                out_port_s2 = self.mac_to_port[dpid].get(server2_mac, ofproto.OFPP_FLOOD)
                out_port_client = self.mac_to_port[dpid].get(client_mac, ofproto.OFPP_FLOOD)

                # 1. Install Forward Rule (Client -> Server2)
                match_fwd = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                            ipv4_src=self.host_info['client']['ip'],
                                            ipv4_dst=self.host_info['server1']['ip'],
                                            ip_proto=6, tcp_dst=tcp_pkt.dst_port)
                
                actions_fwd = [parser.OFPActionSetField(eth_dst=server2_mac),
                               parser.OFPActionSetField(ipv4_dst=self.host_info['server2']['ip']),
                               parser.OFPActionOutput(out_port_s2)]
                
                self.add_flow(datapath, 10, match_fwd, actions_fwd, idle_timeout=5)

                # 2. Immediately install Return Rule (Server2 -> Client, Anticipated)
                match_back = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                             ipv4_src=self.host_info['server2']['ip'],
                                             ipv4_dst=self.host_info['client']['ip'],
                                             ip_proto=6, tcp_src=tcp_pkt.dst_port) 
                                             # Note: In TCP handshake, src_port(Server) == dst_port(sent by Client)

                actions_back = [parser.OFPActionSetField(eth_src=self.host_info['server1']['mac']),
                                parser.OFPActionSetField(ipv4_src=self.host_info['server1']['ip']),
                                parser.OFPActionOutput(out_port_client)]
                
                self.add_flow(datapath, 10, match_back, actions_back, idle_timeout=5)

                # 3. Immediately forward the current forward packet
                data = None
                if msg.buffer_id == ofproto.OFP_NO_BUFFER: data = msg.data
                out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                          in_port=in_port, actions=actions_fwd, data=data)
                datapath.send_msg(out)
                return
            '''
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            # [Mode 2 Ends]
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>


        # =================================================================================
        # General L2 Forwarding (Handle ARP, Ping, and non-redirect traffic)
        # =================================================================================
        if dst_mac in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst_mac]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]
        
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst_mac, eth_src=src_mac)
            self.add_flow(datapath, 1, match, actions, idle_timeout=5)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER: data = msg.data
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)
