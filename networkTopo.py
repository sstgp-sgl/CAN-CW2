#!/usr/bin/env python3

from mininet.net import Mininet
from mininet.node import Controller, RemoteController
from mininet.cli import CLI
from mininet.log import setLogLevel, info

def create_network():
    # Create Mininet network with remote controller (for Ryu)
    net = Mininet(controller=RemoteController)
    
    info('*** Adding controller\n')
    # Add Ryu controller - we'll connect to it later on port 6653
    c0 = net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)
    
    info('*** Adding switch\n')
    # Add one OpenFlow switch
    s1 = net.addSwitch('s1')
    
    info('*** Adding hosts\n')
    # Add hosts with specified IP addresses and MAC addresses
    # Client
    client = net.addHost('client', 
                         ip='10.0.1.5/24',
                         mac='00:00:00:00:00:03')
    
    # Server1
    server1 = net.addHost('server1',
                          ip='10.0.1.2/24',
                          mac='00:00:00:00:00:01')
    
    # Server2
    server2 = net.addHost('server2',
                          ip='10.0.1.3/24',
                          mac='00:00:00:00:00:02')
    
    info('*** Creating links\n')
    # Connect all hosts to the switch
    net.addLink(client, s1)
    net.addLink(server1, s1)
    net.addLink(server2, s1)
    
    info('*** Starting network\n')
    net.start()
    
    # Display network information
    info('*** Network Topology Created Successfully!\n')
    info('*** Host IP and MAC addresses:\n')
    info(f'    Client:  IP=10.0.1.5, MAC=00:00:00:00:00:03\n')
    info(f'    Server1: IP=10.0.1.2, MAC=00:00:00:00:00:01\n')
    info(f'    Server2: IP=10.0.1.3, MAC=00:00:00:00:00:02\n')
    info('*** Switch s1 is connected to all hosts\n')
    info('*** Controller will be connected to Ryu on port 6653\n\n')
    
    info('*** Testing connectivity (you can also test manually)\n')
    info('*** Run these commands in the Mininet CLI:\n')
    info('    pingall          # Test connectivity between all hosts\n')
    info('    client ping -c 3 10.0.1.2  # Test Client to Server1\n')
    info('    client ping -c 3 10.0.1.3  # Test Client to Server2\n')
    
    # Start Mininet CLI for interactive testing
    CLI(net)
    
    info('*** Stopping network\n')
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    create_network()