# == Class: web_hardening
#
# Installs and manages Nginx, deploys the AegisOps status dashboard via EPP,
# and enforces SSH daemon hardening on Ubuntu web nodes.
#
class web_hardening {

  package { 'nginx':
    ensure => installed,
  }

  file { '/var/www/html/index.html':
    ensure  => file,
    owner   => 'root',
    group   => 'root',
    mode    => '0644',
    content => epp('web_hardening/index.html.epp'),
    require => Package['nginx'],
    notify  => Service['nginx'],
  }

  # Enforce PermitRootLogin no in /etc/ssh/sshd_config without external stdlib dependencies
  exec { 'enforce_ssh_permit_root_login_no':
    command => "/bin/sh -c 'if grep -qE \"^[#[:space:]]*PermitRootLogin\" /etc/ssh/sshd_config; then sed -i -E \"s/^[#[:space:]]*PermitRootLogin.*/PermitRootLogin no/\" /etc/ssh/sshd_config; else echo \"PermitRootLogin no\" >> /etc/ssh/sshd_config; fi'",
    unless  => '/bin/grep -qE "^PermitRootLogin[[:space:]]+no([[:space:]]*$|#)" /etc/ssh/sshd_config',
    notify  => Exec['reload_sshd_after_hardening'],
  }

  exec { 'reload_sshd_after_hardening':
    command     => '/usr/sbin/sshd -t && (/bin/systemctl reload ssh || /bin/systemctl reload sshd || true)',
    refreshonly => true,
  }

  service { 'nginx':
    ensure  => running,
    enable  => true,
    require => Package['nginx'],
  }
}
