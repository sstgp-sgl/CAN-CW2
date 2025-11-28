from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp
from ryu.lib.packet import ether_types

class RedirectController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(RedirectController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}

        self.host_info = {
            '10.0.1.5': '00:00:00:00:00:03',   #client
            '10.0.1.2': '00:00:00:00:00:01',   #server1
            '10.0.1.3': '00:00:00:00:00:02',   #server2
        }

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """处理交换机连接，安装table-miss流表项"""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # 创建匹配所有数据包的流表项
        match = parser.OFPMatch()

        # 动作：发送到控制器
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        # 优先级：0（最低）
        self.add_flow(datapath, 0, match, actions, idle_timeout=0)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        # 使用packet库分析接收到的数据包
        pkt = packet.Packet(msg.data)
        
        # 提取各层协议信息
        eth_pkt = pkt.get_protocol(ethernet.ethernet)
        if not eth_pkt:
            return
        
        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        arp_pkt = pkt.get_protocol(arp.arp)
        
        # 获取MAC地址
        dst_mac = eth_pkt.dst
        src_mac = eth_pkt.src
        
        # 记录日志
        self.logger.info("packet in dpid:%s src:%s dst:%s port:%s", 
                        datapath.id, src_mac, dst_mac, in_port)

        # 学习MAC地址
        self.mac_to_port.setdefault(datapath.id, {})
        self.mac_to_port[datapath.id][src_mac] = in_port

        # 根据协议类型分发处理
        if arp_pkt:
            self.handle_arp(datapath, in_port, eth_pkt, arp_pkt, msg.data)
        elif ipv4_pkt:
            # 获取IP地址信息
            ip_src = ipv4_pkt.src
            ip_dst = ipv4_pkt.dst
            self.handle_ip(datapath, in_port, eth_pkt, ipv4_pkt, tcp_pkt, msg.data)
        
    def add_flow(self, datapath, priority, match, actions, idle_timeout=5):
        """添加流表项到交换机"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # 设置idle_timeout=5（关键要求！）
        # 构建FlowMod消息
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]

        mod = parser.OFPFlowMod(
            datapath=datapath, 
            priority=priority,
            match=match, 
            instructions=inst,
            idle_timeout=idle_timeout  # 设置idle_timeout=5（关键要求！）
        )
        # 发送到交换机
        datapath.send_msg(mod)


    def handle_arp(self, datapath, in_port, eth, arp_pkt, data):
        """最小化ARP处理 - 只回复ARP请求"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        if arp_pkt.opcode == arp.ARP_REQUEST:
            # 只回复知道的IP地址
            if arp_pkt.dst_ip in self.host_info:
                target_mac = self.host_info[arp_pkt.dst_ip]
                
                # 构建ARP回复
                arp_reply = packet.Packet()
                arp_reply.add_protocol(ethernet.ethernet(
                    ethertype=eth.ethertype,
                    dst=eth.src,
                    src=target_mac
                ))
                arp_reply.add_protocol(arp.arp(
                    opcode=arp.ARP_REPLY,
                    src_mac=target_mac,
                    src_ip=arp_pkt.dst_ip,
                    dst_mac=eth.src,
                    dst_ip=arp_pkt.src_ip
                ))
                
                # 发送回复
                actions = [parser.OFPActionOutput(in_port)]
                out = parser.OFPPacketOut(
                    datapath=datapath,
                    buffer_id=ofproto.OFP_NO_BUFFER,
                    in_port=ofproto.OFPP_CONTROLLER,
                    actions=actions,
                    data=arp_reply.data
                )
                datapath.send_msg(out)

    def handle_ip(self, datapath, in_port, eth, ip_pkt, tcp_pkt, data):
        """处理IP数据包 - 实现TCP重定向逻辑（Task 5.1）"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        dpid = datapath.id

        # 获取IP地址
        ip_src = ip_pkt.src
        ip_dst = ip_pkt.dst

        # 检查是否是TCP SYN包（Task 5.1要求）
        if (tcp_pkt and tcp_pkt.bits & tcp.TCP_SYN and 
            not (tcp_pkt.bits & tcp.TCP_ACK)):
            
            # 如果是Client到Server1的TCP SYN包，重定向到Server2
            if ip_src == '10.0.1.5' and ip_dst == '10.0.1.2':
                
                # 选择Server2的端口
                if self.host_info['10.0.1.3']['mac'] in self.mac_to_port[dpid]:
                    server2_port = self.mac_to_port[dpid][self.host_info['10.0.1.3']['mac']]
                    
                    self.logger.info("TCP SYN detected: %s -> %s (Redirecting to Server2)", 
                                   ip_src, ip_dst)
                    
                    # 为重定向创建流表项
                    match = parser.OFPMatch(
                        eth_type=ether_types.ETH_TYPE_IP,
                        ipv4_src=ip_src,
                        ipv4_dst=ip_dst,
                        ip_proto=6,  # TCP
                        tcp_src=tcp_pkt.src_port,
                        tcp_dst=tcp_pkt.dst_port
                    )
                    
                    # 重定向动作：修改目标MAC和IP
                    actions = [
                        parser.OFPActionSetField(eth_dst=self.host_info['10.0.1.3']['mac']),
                        parser.OFPActionSetField(ipv4_dst=self.host_info['10.0.1.3']['ip']),
                        parser.OFPActionOutput(port=server2_port)
                    ]
                    
                    # 安装重定向流表项
                    self.add_flow(datapath, 10, match, actions, idle_timeout=5)
                    
                    # 同时创建回程流表项（Server2回复Client）
                    if self.host_info['10.0.1.5']['mac'] in self.mac_to_port[dpid]:
                        client_port = self.mac_to_port[dpid][self.host_info['10.0.1.5']['mac']]
                        
                        return_match = parser.OFPMatch(
                            eth_type=ether_types.ETH_TYPE_IP,
                            ipv4_src=self.host_info['10.0.1.3']['ip'],
                            ipv4_dst=self.host_info['10.0.1.5']['ip'],
                            ip_proto=6,
                            tcp_src=tcp_pkt.dst_port,  # 注意端口反转
                            tcp_dst=tcp_pkt.src_port
                        )
                        
                        return_actions = [
                            parser.OFPActionSetField(eth_dst=self.host_info['10.0.1.5']['mac']),
                            parser.OFPActionSetField(ipv4_dst=self.host_info['10.0.1.5']['ip']),
                            parser.OFPActionOutput(port=client_port)
                        ]
                        
                        self.add_flow(datapath, 10, return_match, return_actions, idle_timeout=5)
                        self.logger.info("Return flow installed for Server2->Client")
                    
                    self.logger.info("Redirect flow installed: Client->Server1 → Server2")
                    
                    # 发送修改后的Packet-Out到Server2（Task 5.1要求）
                    # 重新构建数据包以应用修改
                    pkt_modified = packet.Packet(data)
                    eth_modified = pkt_modified.get_protocol(ethernet.ethernet)
                    ip_modified = pkt_modified.get_protocol(ipv4.ipv4)
                    
                    # 修改目标MAC和IP
                    eth_modified.dst = self.host_info['10.0.1.3']['mac']
                    ip_modified.dst = self.host_info['10.0.1.3']['ip']
                    
                    # 重新计算校验和
                    pkt_modified.serialize()
                    
                    out = parser.OFPPacketOut(
                        datapath=datapath,
                        buffer_id=ofproto.OFP_NO_BUFFER,
                        in_port=in_port,
                        actions=actions,
                        data=pkt_modified.data
                    )
                    datapath.send_msg(out)
                    return

        # 对于其他IP包，正常转发
        if eth.dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][eth.dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]
        
        # 发送Packet-Out
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=in_port,
            actions=actions,
            data=data
        )
        datapath.send_msg(out)