from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp
from ryu.lib.packet import ether_types, in_proto


class ForwardController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # 静态配置常量
    CLIENT_IP = '10.0.1.5'
    SERVER1_IP = '10.0.1.2'
    IDLE_TIMEOUT_SEC = 5  # Task 2/4.1 要求：5秒超时
    FLOW_PRIORITY = 10

    def __init__(self, *args, **kwargs):
        super(ForwardController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}

        # 静态主机信息映射 (Proxy ARP 核心数据)
        self.host_info = {
            self.CLIENT_IP: '00:00:00:00:00:03',
            self.SERVER1_IP: '00:00:00:00:00:01',
            '10.0.1.3': '00:00:00:00:00:02',
        }
        self.SERVER1_MAC = self.host_info[self.SERVER1_IP]

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """安装 Table-miss 流表 (优先级 0)。"""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions, idle_timeout=0)

    def add_flow(self, datapath, priority, match, actions, idle_timeout):
        """构建并下发流表，管理超时机制。"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]

        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                idle_timeout=idle_timeout,
                                match=match, instructions=inst)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        """核心流量处理：L2 学习与 L4 业务流表安装。"""
        msg = ev.msg
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        # 忽略 LLDP 流量
        if eth.ethertype == ether_types.ETH_TYPE_LLDP: return

        dst = eth.dst
        src = eth.src
        dpid = datapath.id

        # 1. MAC 地址学习
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        out_port = ofproto.OFPP_FLOOD

        # 2. 处理 ARP 包 (Task 2: 连通性)
        arp_pkt = pkt.get_protocols(arp.arp)
        if arp_pkt:
            self.handle_arp(datapath, in_port, eth, arp_pkt[0])
            return  # ARP 处理完毕，立即返回

        # 3. 处理 IP/TCP 业务逻辑 (Task 4.1: 转发)
        ip_pkt = pkt.get_protocols(ipv4.ipv4)
        if ip_pkt:
            tcp_pkt = pkt.get_protocols(tcp.tcp)

            # 确定输出端口
            if dst in self.mac_to_port[dpid]:
                out_port = self.mac_to_port[dpid][dst]

            if out_port != ofproto.OFPP_FLOOD and tcp_pkt:
                is_syn = tcp_pkt[0].bits & tcp.TCP_SYN
                is_client_to_server1 = (ip_pkt[0].src == self.CLIENT_IP) and (ip_pkt[0].dst == self.SERVER1_IP)

                # 检查是否是 Client 到 Server1 的 SYN 包
                if is_syn and is_client_to_server1:

                    server1_port = self.mac_to_port[dpid].get(self.SERVER1_MAC)

                    if server1_port:
                        # --- A. 正向流 (Client -> Server1) ---
                        match_forward = parser.OFPMatch(
                            eth_type=ether_types.ETH_TYPE_IP, ipv4_src=self.CLIENT_IP,
                            ipv4_dst=self.SERVER1_IP, ip_proto=in_proto.IPPROTO_TCP
                        )
                        actions_forward = [parser.OFPActionOutput(server1_port)]
                        self.add_flow(datapath, self.FLOW_PRIORITY, match_forward,
                                      actions_forward, idle_timeout=self.IDLE_TIMEOUT_SEC)

                        # --- B. 反向流 (Server1 -> Client) ---
                        match_reverse = parser.OFPMatch(
                            eth_type=ether_types.ETH_TYPE_IP, ipv4_src=self.SERVER1_IP,
                            ipv4_dst=self.CLIENT_IP, ip_proto=in_proto.IPPROTO_TCP
                        )
                        actions_reverse = [parser.OFPActionOutput(in_port)]
                        self.add_flow(datapath, self.FLOW_PRIORITY, match_reverse,
                                      actions_reverse, idle_timeout=self.IDLE_TIMEOUT_SEC)

        # 4. Packet_Out：转发当前的 Packet_In 报文
        actions = [parser.OFPActionOutput(out_port)]
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    def handle_arp(self, datapath, in_port, eth, arp_pkt):
        """
        Proxy ARP 代理：仅回复已知目标 IP 的 ARP 请求。
        """
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        if arp_pkt.opcode == arp.ARP_REQUEST:
            dst_ip = arp_pkt.dst_ip

            # 如果目标 IP 在 host_info 中，则构造 ARP Reply
            if dst_ip in self.host_info:
                target_mac = self.host_info[dst_ip]

                # 构造 ARP Reply 报文
                e = ethernet.ethernet(dst=eth.src, src=target_mac,
                                      ethertype=ether_types.ETH_TYPE_ARP)
                a = arp.arp(hwtype=1, proto=0x0800, hlen=6, plen=4,
                            opcode=arp.ARP_REPLY, src_mac=target_mac, src_ip=dst_ip,
                            dst_mac=eth.src, dst_ip=arp_pkt.src_ip)

                p = packet.Packet()
                p.add_protocol(e)
                p.add_protocol(a)
                p.serialize()

                # 通过 Packet_Out 将 ARP Reply 发回给请求者
                actions = [parser.OFPActionOutput(in_port)]
                out = parser.OFPPacketOut(datapath=datapath, buffer_id=ofproto.OFP_NO_BUFFER,
                                          in_port=ofproto.OFPP_CONTROLLER,
                                          actions=actions, data=p.data)
                datapath.send_msg(out)

            # 否则 (目标 IP 未知)，不执行任何操作，让交换机丢弃 (最精简的处理方式)