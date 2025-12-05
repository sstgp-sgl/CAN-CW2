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
        
        # [配置] 必须与 networkTopo.py 完全一致
        self.host_info = {
            'client':  {'ip': '10.0.1.5', 'mac': '00:00:00:00:00:03'},
            'server1': {'ip': '10.0.1.2', 'mac': '00:00:00:00:00:01'},
            'server2': {'ip': '10.0.1.3', 'mac': '00:00:00:00:00:02'},
        }

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """安装 Table-miss 流表"""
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
        
        # 自学习 MAC 地址 (这对 ARP 和重定向都很重要)
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src_mac] = in_port
        
        # 解析协议
        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        
        # --- Task 5.1: TCP 重定向逻辑 ---
        if ipv4_pkt and tcp_pkt:
            # 1. 拦截 Client -> Server1 的 TCP SYN 包
            if (ipv4_pkt.src == self.host_info['client']['ip'] and 
                ipv4_pkt.dst == self.host_info['server1']['ip'] and
                (tcp_pkt.bits & tcp.TCP_SYN)):
                
                self.logger.info(">>> REDIRECT: Client -> Server1 redirected to Server2")
                
                # 获取 Server2 端口
                server2_mac = self.host_info['server2']['mac']
                out_port = self.mac_to_port[dpid].get(server2_mac, ofproto.OFPP_FLOOD)

                # 去程流表: 改 dst_mac 为 Server2, 改 dst_ip 为 Server2
                match_fwd = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                            ipv4_src=self.host_info['client']['ip'],
                                            ipv4_dst=self.host_info['server1']['ip'],
                                            ip_proto=6, tcp_dst=tcp_pkt.dst_port)
                actions_fwd = [parser.OFPActionSetField(eth_dst=server2_mac),
                               parser.OFPActionSetField(ipv4_dst=self.host_info['server2']['ip']),
                               parser.OFPActionOutput(out_port)]
                self.add_flow(datapath, 10, match_fwd, actions_fwd, idle_timeout=5)

                # 回程流表: 改 src_mac 为 Server1, 改 src_ip 为 Server1 (欺骗 Client)
                # 注意：必须确保控制器已经学到了 Client 在哪个口
                if self.host_info['client']['mac'] in self.mac_to_port[dpid]:
                    client_port = self.mac_to_port[dpid][self.host_info['client']['mac']]
                    match_back = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                                 ipv4_src=self.host_info['server2']['ip'],
                                                 ipv4_dst=self.host_info['client']['ip'],
                                                 ip_proto=6, tcp_src=tcp_pkt.dst_port)
                    actions_back = [parser.OFPActionSetField(eth_src=self.host_info['server1']['mac']),
                                    parser.OFPActionSetField(ipv4_src=self.host_info['server1']['ip']),
                                    parser.OFPActionOutput(client_port)]
                    self.add_flow(datapath, 10, match_back, actions_back, idle_timeout=5)

                # 立即转发当前的 SYN 包
                data = None
                if msg.buffer_id == ofproto.OFP_NO_BUFFER: data = msg.data
                out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                          in_port=in_port, actions=actions_fwd, data=data)
                datapath.send_msg(out)
                return

        # --- 通用 L2 转发 (处理 ARP, Ping, 普通 TCP) ---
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
