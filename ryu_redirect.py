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
        
        # [配置] Host 信息，必须与 networkTopo.py 一致
        self.host_info = {
            'client':  {'ip': '10.0.1.5', 'mac': '00:00:00:00:00:03'},
            'server1': {'ip': '10.0.1.2', 'mac': '00:00:00:00:00:01'}, # 虚假目标
            'server2': {'ip': '10.0.1.3', 'mac': '00:00:00:00:00:02'}, # 真实目标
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
        
        # 基础自学习 MAC 地址
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src_mac] = in_port
        
        # 解析 L3/L4 协议
        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        
        # =================================================================================
        # Task 5.1: TCP 重定向逻辑实验区
        # =================================================================================
        
        if ipv4_pkt and tcp_pkt:
            
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            # 【模式 1：响应式 (Reactive)】 - 当前状态：开启 (ACTIVE)
            # 实验步骤 1：使用此模式运行，预期延迟略高于 Forwarding
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            
            # 1. 拦截去程 (Client -> Server1)
            if (ipv4_pkt.src == self.host_info['client']['ip'] and 
                ipv4_pkt.dst == self.host_info['server1']['ip']):
                
                self.logger.info("Mode 1 [Reactive]: Client -> Server1 (Installing Forward Rule ONLY)")
                
                server2_mac = self.host_info['server2']['mac']
                out_port = self.mac_to_port[dpid].get(server2_mac, ofproto.OFPP_FLOOD)

                # 仅安装去程流表: 改 dst IP/MAC 为 Server2
                match_fwd = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                            ipv4_src=self.host_info['client']['ip'],
                                            ipv4_dst=self.host_info['server1']['ip'],
                                            ip_proto=6, tcp_dst=tcp_pkt.dst_port)
                
                actions_fwd = [parser.OFPActionSetField(eth_dst=server2_mac),
                               parser.OFPActionSetField(ipv4_dst=self.host_info['server2']['ip']),
                               parser.OFPActionOutput(out_port)]
                
                self.add_flow(datapath, 10, match_fwd, actions_fwd, idle_timeout=5)

                # 立即转发
                data = None
                if msg.buffer_id == ofproto.OFP_NO_BUFFER: data = msg.data
                out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                          in_port=in_port, actions=actions_fwd, data=data)
                datapath.send_msg(out)
                return

            # 2. 拦截回程 (Server2 -> Client)
            # 因为没有预先安装回程流表，Server2 回复 SYN-ACK 时会触发 Packet-In
            elif (ipv4_pkt.src == self.host_info['server2']['ip'] and 
                  ipv4_pkt.dst == self.host_info['client']['ip']):
                
                self.logger.info("Mode 1 [Reactive]: Server2 -> Client (Installing Return Rule)")
                
                client_mac = self.host_info['client']['mac']
                out_port = self.mac_to_port[dpid].get(client_mac, ofproto.OFPP_FLOOD)

                # 安装回程流表: 改 src IP/MAC 为 Server1 (欺骗 Client)
                match_back = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                             ipv4_src=self.host_info['server2']['ip'],
                                             ipv4_dst=self.host_info['client']['ip'],
                                             ip_proto=6, tcp_src=tcp_pkt.src_port)
                
                actions_back = [parser.OFPActionSetField(eth_src=self.host_info['server1']['mac']),
                                parser.OFPActionSetField(ipv4_src=self.host_info['server1']['ip']),
                                parser.OFPActionOutput(out_port)]
                
                self.add_flow(datapath, 10, match_back, actions_back, idle_timeout=5)

                # 立即转发
                data = None
                if msg.buffer_id == ofproto.OFP_NO_BUFFER: data = msg.data
                out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                          in_port=in_port, actions=actions_back, data=data)
                datapath.send_msg(out)
                return

            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            # 【模式 1 结束】
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>


            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            # 【模式 2：双向 (Bi-directional)】 - 当前状态：已注释 (COMMENTED OUT)
            # 实验步骤 2：注释掉上面的模式 1，取消下面代码的注释。预期延迟最低。
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            '''
            if (ipv4_pkt.src == self.host_info['client']['ip'] and 
                ipv4_pkt.dst == self.host_info['server1']['ip']):
                
                self.logger.info("Mode 2 [Bi-directional]: Client -> Server1 (Installing BOTH Rules)")
                
                server2_mac = self.host_info['server2']['mac']
                client_mac = self.host_info['client']['mac']
                
                # 寻找端口
                out_port_s2 = self.mac_to_port[dpid].get(server2_mac, ofproto.OFPP_FLOOD)
                out_port_client = self.mac_to_port[dpid].get(client_mac, ofproto.OFPP_FLOOD)

                # 1. 安装去程流表 (Client -> Server2)
                match_fwd = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                            ipv4_src=self.host_info['client']['ip'],
                                            ipv4_dst=self.host_info['server1']['ip'],
                                            ip_proto=6, tcp_dst=tcp_pkt.dst_port)
                
                actions_fwd = [parser.OFPActionSetField(eth_dst=server2_mac),
                               parser.OFPActionSetField(ipv4_dst=self.host_info['server2']['ip']),
                               parser.OFPActionOutput(out_port_s2)]
                
                self.add_flow(datapath, 10, match_fwd, actions_fwd, idle_timeout=5)

                # 2. 立即安装回程流表 (Server2 -> Client，预判)
                match_back = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                             ipv4_src=self.host_info['server2']['ip'],
                                             ipv4_dst=self.host_info['client']['ip'],
                                             ip_proto=6, tcp_src=tcp_pkt.dst_port) 
                                             # 注: TCP握手时 src_port(Server) == dst_port(Client发出的)

                actions_back = [parser.OFPActionSetField(eth_src=self.host_info['server1']['mac']),
                                parser.OFPActionSetField(ipv4_src=self.host_info['server1']['ip']),
                                parser.OFPActionOutput(out_port_client)]
                
                self.add_flow(datapath, 10, match_back, actions_back, idle_timeout=5)

                # 3. 立即转发当前去程包
                data = None
                if msg.buffer_id == ofproto.OFP_NO_BUFFER: data = msg.data
                out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                          in_port=in_port, actions=actions_fwd, data=data)
                datapath.send_msg(out)
                return
            '''
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
            # 【模式 2 结束】
            # >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>


        # =================================================================================
        # 通用 L2 转发 (处理 ARP, Ping, 以及非重定向流量)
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
