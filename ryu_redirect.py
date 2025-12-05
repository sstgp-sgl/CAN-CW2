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
        
        # 从拓扑图中获取 MAC 地址（这里需要你根据拓扑图填写）
        self.server1_mac = '00:00:00:00:00:01'  # Server1 MAC
        self.server2_mac = '00:00:00:00:00:02'  # Server2 MAC
        self.client_mac = '00:00:00:00:00:03'   # Client MAC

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

        dst = eth.dst
        src = eth.src

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        self.logger.info("packet in %s %s %s %s", dpid, src, dst, in_port)

        # 学习源MAC地址以避免下次泛洪
        self.mac_to_port[dpid][src] = in_port

        # 检查是否为TCP SYN包且目标IP是Server1
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        
        # 判断是否需要重定向
        redirect = False
        if ip_pkt and tcp_pkt and tcp_pkt.bits & tcp.TCP_SYN and not tcp_pkt.bits & tcp.TCP_ACK:
            if ip_pkt.dst == self.server1_ip:
                self.logger.info("TCP SYN detected for Server1, redirecting to Server2")
                redirect = True
        
        # 决定输出端口
        if redirect:
            # 重定向到Server2
            out_port = self.mac_to_port[dpid].get(self.server2_mac, None)
            if out_port is None:
                out_port = ofproto.OFPP_FLOOD
            # 修改目标MAC地址为Server2的MAC
            actions = [parser.OFPActionSetField(eth_dst=self.server2_mac),
                       parser.OFPActionOutput(out_port)]
        else:
            # 正常转发
            if dst in self.mac_to_port[dpid]:
                out_port = self.mac_to_port[dpid][dst]
            else:
                out_port = ofproto.OFPP_FLOOD
            actions = [parser.OFPActionOutput(out_port)]

        # 如果不是泛洪，则安装流表项
        if out_port != ofproto.OFPP_FLOOD:
            if redirect:
                # 对于重定向的流量，匹配Client->Server1的TCP流量
                match = parser.OFPMatch(
                    in_port=in_port,
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_src=ip_pkt.src if ip_pkt else '0.0.0.0',
                    ipv4_dst=self.server1_ip,
                    ip_proto=6,  # TCP
                    tcp_src=tcp_pkt.src_port if tcp_pkt else 0,
                    tcp_dst=tcp_pkt.dst_port if tcp_pkt else 0
                )
                # 重定向动作
                actions_for_flow = [
                    parser.OFPActionSetField(eth_dst=self.server2_mac),
                    parser.OFPActionOutput(out_port)
                ]
            else:
                # 正常流表项
                match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
                actions_for_flow = actions
            
            # 安装流表项
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 2 if redirect else 1, match, 
                            actions_for_flow, idle_timeout=5, buffer_id=msg.buffer_id)
                return
            else:
                self.add_flow(datapath, 2 if redirect else 1, match, 
                            actions_for_flow, idle_timeout=5)
        
        # 发送Packet-Out
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)
