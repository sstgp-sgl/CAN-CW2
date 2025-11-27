from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp

class ForwardController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(ForwardController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}

        self.host_info = {
            '10.0.1.5': '00:00:00:00:00:03',   #client
            '10.0.1.2': '00:00:00:00:00:01',   #server1
            '10.0.1.3': '00:00:00:00:00:02',   #server2
        }

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):

        
    def add_flow(self, datapath, priority, match, actions, idle_timeout=0):


    def _packet_in_handler(self, ev):

    def handle_arp(self, datapath, in_port, eth, arp_pkt):