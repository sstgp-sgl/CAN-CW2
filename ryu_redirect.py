from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp
from ryu.lib.packet import ether_types

class RyuRedirect(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(RyuRedirect, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        
        # Server1 和 Server2 的 IP 和 MAC 地址
        self.server1_ip = '10.0.1.2'
        self.server2_ip = '10.0.1.3'
        self.client_ip = '10.0.1.5'
        
        # 从拓扑图中获取 MAC 地址
        self.server1_mac = '00:00:00:00:00:02'  # Server1 MAC
        self.server2_mac = '00:00:00:00:00:03'  # Server2 MAC
        self.client_mac = '00:00:00:00:00:05'   # Client MAC
        
        # 记录重定向的连接
        self.redirected_connections = {}  # key: (client_ip, client_port, server1_ip, server1_port)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """安装table-miss流表项"""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions, idle_timeout=0)

    def add_flow(self, datapath, priority, match, actions, idle_timeout=5, buffer_id=None):
        """添加流表项到交换机"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]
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
        """处理Packet-In事件"""
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if not eth:
            return

        # 跳过LLDP包
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst_mac = eth.dst
        src_mac = eth.src

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        self.logger.info("packet in %s %s %s %s", dpid, src_mac, dst_mac, in_port)

        # 学习源MAC地址以避免下次泛洪
        self.mac_to_port[dpid][src_mac] = in_port

        # 获取IP和TCP层信息
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        
        # 处理ARP请求（确保ping能通）
        if eth.ethertype == ether_types.ETH_TYPE_ARP:
            self.handle_arp(datapath, in_port, pkt, msg.data)
            return
        
        # 判断是否为需要重定向的流量
        out_port = None
        actions = []
        install_flow = False
        flow_match = None
        flow_actions = []
        flow_priority = 1
        
        # 1. 检查是否为从Client到Server1的TCP SYN包
        if (ip_pkt and tcp_pkt and 
            ip_pkt.src == self.client_ip and 
            ip_pkt.dst == self.server1_ip and
            tcp_pkt.bits & tcp.TCP_SYN and not tcp_pkt.bits & tcp.TCP_ACK):
            
            self.logger.info("TCP SYN from Client to Server1 detected - REDIRECTING to Server2")
            
            # 记录这个连接被重定向
            conn_key = (self.client_ip, tcp_pkt.src_port, self.server1_ip, tcp_pkt.dst_port)
            self.redirected_connections[conn_key] = self.server2_ip
            
            # 输出端口是Server2的端口
            out_port = self.mac_to_port[dpid].get(self.server2_mac)
            if out_port is None:
                out_port = ofproto.OFPP_FLOOD
            
            # 修改目标MAC为Server2的MAC，目标IP保持为Server1（欺骗Client）
            # 同时修改源MAC为Server1的MAC（欺骗Server2）
            actions = [
                parser.OFPActionSetField(eth_dst=self.server2_mac),
                parser.OFPActionSetField(eth_src=self.server1_mac),
                parser.OFPActionOutput(out_port)
            ]
            
            # 为后续流量创建流表项（Client→Server1→Server2）
            flow_match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=self.client_ip,
                ipv4_dst=self.server1_ip,
                ip_proto=6,  # TCP
                tcp_src=tcp_pkt.src_port,
                tcp_dst=tcp_pkt.dst_port
            )
            
            flow_actions = [
                parser.OFPActionSetField(eth_dst=self.server2_mac),
                parser.OFPActionSetField(eth_src=self.server1_mac),
                parser.OFPActionOutput(out_port)
            ]
            flow_priority = 10  # 高优先级
            install_flow = True
        
        # 2. 检查是否为从Server2到Client的回复包（需要修改源IP）
        elif (ip_pkt and tcp_pkt and 
              ip_pkt.src == self.server2_ip and 
              ip_pkt.dst == self.client_ip):
            
            # 检查这个连接是否是被重定向的
            conn_key = (self.client_ip, tcp_pkt.dst_port, self.server1_ip, tcp_pkt.src_port)
            if conn_key in self.redirected_connections:
                self.logger.info("Reply from Server2 to Client - translating source to Server1")
                
                # 输出端口是Client的端口
                out_port = self.mac_to_port[dpid].get(self.client_mac)
                if out_port is None:
                    out_port = ofproto.OFPP_FLOOD
                
                # 修改源MAC为Server1的MAC，源IP为Server1的IP（欺骗Client）
                actions = [
                    parser.OFPActionSetField(eth_src=self.server1_mac),
                    parser.OFPActionSetField(ipv4_src=self.server1_ip),
                    parser.OFPActionOutput(out_port)
                ]
                
                # 为后续流量创建流表项（Server2→Client→看起来像Server1）
                flow_match = parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_src=self.server2_ip,
                    ipv4_dst=self.client_ip,
                    ip_proto=6,  # TCP
                    tcp_src=tcp_pkt.src_port,
                    tcp_dst=tcp_pkt.dst_port
                )
                
                flow_actions = [
                    parser.OFPActionSetField(eth_src=self.server1_mac),
                    parser.OFPActionSetField(ipv4_src=self.server1_ip),
                    parser.OFPActionOutput(out_port)
                ]
                flow_priority = 10  # 高优先级
                install_flow = True
        
        # 3. 普通转发
        if out_port is None:
            if dst_mac in self.mac_to_port[dpid]:
                out_port = self.mac_to_port[dpid][dst_mac]
                actions = [parser.OFPActionOutput(out_port)]
                install_flow = True
                flow_match = parser.OFPMatch(in_port=in_port, eth_dst=dst_mac, eth_src=src_mac)
                flow_actions = actions
            else:
                out_port = ofproto.OFPP_FLOOD
                actions = [parser.OFPActionOutput(out_port)]
        
        # 安装流表项（如果不是泛洪）
        if install_flow and out_port != ofproto.OFPP_FLOOD and flow_match:
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, flow_priority, flow_match, flow_actions, 
                            idle_timeout=5, buffer_id=msg.buffer_id)
                if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                    return
            else:
                self.add_flow(datapath, flow_priority, flow_match, flow_actions, idle_timeout=5)
        
        # 发送Packet-Out
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)
