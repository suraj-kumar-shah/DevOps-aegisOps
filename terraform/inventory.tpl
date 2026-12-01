[monitoring]
monitor-node ansible_host=${monitor_public_ip} private_ip=${monitor_private_ip}

[webservers]
web-node ansible_host=${web_public_ip} private_ip=${web_private_ip}

[all:vars]
ansible_user=ubuntu
ansible_ssh_private_key_file=../int333-key.pem
ansible_ssh_common_args=-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
ansible_python_interpreter=/usr/bin/python3

[hybrid_nodes]
local-ubuntu-node ansible_host=192.168.64.13 ansible_user=kaliubuntu
