# AegisOps — Automated Cloud Infrastructure, Hardening & Monitoring (INT333)

**AegisOps** is an end-to-end DevOps automation stack deployed on AWS (`ap-southeast-2`, Sydney) using **Terraform**, **Ansible**, **Puppet**, and **Nagios 4**.

## Architecture

- **Terraform (`terraform/`)**: Provisions two Ubuntu 24.04 LTS `t3.micro` EC2 instances (`AegisOps-Monitor-Node` and `AegisOps-Web-Node`), a security group (`aegisops-int333-sg`) opening ports `22`, `80`, and `5666` (plus internal ICMP for Nagios ping checks), and dynamically generates `ansible/inventory.ini`.
- **Ansible (`ansible/`)**: Multi-play orchestration with roles, variables, tags, and handlers:
  - **Play 1 (`common`)**: Updates `apt` cache and installs `curl`, `wget`, `unzip`.
  - **Play 2 (`webserver`)**: Installs `nginx`, `puppet`, `nagios-nrpe-server`, and `monitoring-plugins`; copies the Puppet module; runs `puppet apply`; configures NRPE `allowed_hosts` with `monitor-node`'s private IP and registers `check_load` + `check_disk`.
  - **Play 3 (`monitoring`)**: Installs `nagios4`, `monitoring-plugins`, `nagios-nrpe-plugin`, `apache2`, and `apache2-utils`; configures Apache2 Basic Auth (`nagiosadmin` / `admin123`); and deploys `nagios/aegisops_nodes.cfg` with `web-node`'s IP.
- **Puppet (`puppet/modules/web_hardening/`)**: Enforces Nginx installation/service state, renders the dark-theme `AegisOps — Automated Cloud Node` dashboard using Facter facts (`networking.hostname`, `networking.ip`, `os.distro.description`), and hardens `/etc/ssh/sshd_config` (`PermitRootLogin no`).
- **Nagios (`nagios/aegisops_nodes.cfg`)**: Monitors `web-node` for `PING`, `HTTP`, `SSH`, `Current Load (NRPE)`, and `Root Partition Disk (NRPE)`.

---

## Prerequisites

- AWS CLI configured for `ap-southeast-2`
- SSH private key at `./int333-key.pem` (matching AWS key pair `int333-key`, permissions `chmod 400 int333-key.pem`)
- Local tools installed: `terraform` (>= 1.5) and `ansible` / `ansible-playbook`

---

## 1. Provision AWS Infrastructure with Terraform

```bash
cd terraform
terraform init
terraform plan
terraform apply -auto-approve
```

Verify the outputs (`monitor_node_public_ip` and `web_node_public_ip`) and confirm `ansible/inventory.ini` was generated:

```bash
terraform output
cat ../ansible/inventory.ini
```

---

## 2. Configure Nodes with Ansible

Wait ~30–60 seconds after EC2 launch for SSH/cloud-init to settle, then run the playbook from the `ansible/` directory:

```bash
cd ../ansible
ansible all -m ping
ansible-playbook site.yml
```

*(Optional)* Run specific plays or components using tags:

```bash
ansible-playbook site.yml --tags puppet
ansible-playbook site.yml --tags nagios
```

---

## 3. Verify the Live Website

Grab `web_node_public_ip` from Terraform outputs and visit it in your browser or test with `curl`:

```bash
WEB_IP=$(cd ../terraform && terraform output -raw web_node_public_ip)
curl -I http://$WEB_IP
```

Open `http://<web_node_public_ip>` in a browser to see the **AegisOps — Automated Cloud Node** dark-theme dashboard displaying live Facter hostname, IP, OS details, and Puppet-managed status.

---

## 4. Test Puppet Drift Remediation

Simulate configuration drift by SSHing into `web-node`, deleting `/var/www/html/index.html`, and re-running `puppet apply` to restore it automatically:

```bash
ssh -i int333-key.pem ubuntu@$(cd terraform && terraform output -raw web_node_public_ip)
```

On `web-node`:

```bash
# 1. Simulate drift by deleting the Puppet-managed index page
sudo rm -f /var/www/html/index.html

# 2. Verify Nginx returns 404 or default error
curl -I http://localhost

# 3. Re-run Puppet to remediate drift
sudo puppet apply \
  --modulepath=/etc/puppetlabs/code/environments/production/modules \
  -e "include web_hardening"

# 4. Confirm index.html and SSH hardening are restored
curl -I http://localhost
grep "^PermitRootLogin" /etc/ssh/sshd_config
```

---

## 5. View the Nagios 4 Web Dashboard

Get `monitor_node_public_ip` from Terraform outputs:

```bash
cd terraform && terraform output -raw monitor_node_public_ip
```

Open your browser to:

- **URL**: `http://<monitor_node_public_ip>/nagios4`
- **Username**: `nagiosadmin`
- **Password**: `admin123`

Click **Services** in the left sidebar to inspect `web-node` checks:
- `PING`
- `HTTP`
- `SSH`
- `Current Load (NRPE)`
- `Root Partition Disk (NRPE)`

---

## 6. Cleanup (Avoid AWS Charges)

When finished testing or presenting:

```bash
cd terraform
terraform destroy -auto-approve
```
