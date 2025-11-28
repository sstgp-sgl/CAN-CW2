# CAN-CW2
# CAN201 Networking Project - Part II

## Project Overview
This project implements a Software-Defined Networking (SDN) system using Mininet and Ryu controller to demonstrate traffic forwarding and redirection capabilities.

## Network Topology
- **Client**: 10.0.1.5/24, MAC: 00:00:00:00:00:05
- **Server1**: 10.0.1.2/24, MAC: 00:00:00:00:00:02  
- **Server2**: 10.0.1.3/24, MAC: 00:00:00:00:00:03
- **Switch**: OpenFlow switch connecting all hosts

## Required Files
- `networkTopo.py` - Mininet topology (Task 1)
- `ryu_forward.py` - Forwarding controller (Tasks 2 & 4.1)
- `ryu_redirect.py` - Redirection controller (Tasks 2 & 5.1)
- `client.py` - TCP client program (given)
- `server.py` - TCP server program (given)

## Setup Instructions

### 1. Start Network Topology
```bash
sudo python3 networkTopo.py
```

### 2. Strat forward or redirect on another terminal
```bash
ryu_manager ryu_forward.py
ryu_manager ryu_redirect.py
```

### 3. Test connection
back to mininet
```bash
mininet -> pingall
mininet -> client ping -c 3 10.0.1.2
mininet -> client ping -c 3 10.0.1.3

# Start client (connects to Server1 but may be redirected)
mininet> client python3 client.py
```
