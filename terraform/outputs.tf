output "monitor_node_public_ip" {
  description = "Public IP address of the AegisOps Nagios monitoring node"
  value       = aws_instance.monitor_node.public_ip
}

output "web_node_public_ip" {
  description = "Public IP address of the AegisOps Nginx/Puppet web node"
  value       = aws_instance.web_node.public_ip
}

output "monitor_node_private_ip" {
  description = "Private IP address of the AegisOps Nagios monitoring node"
  value       = aws_instance.monitor_node.private_ip
}

output "web_node_private_ip" {
  description = "Private IP address of the AegisOps Nginx/Puppet web node"
  value       = aws_instance.web_node.private_ip
}
