from vulnscan.fingerprint import identify


def test_openssh():
    s = identify(22, "SSH-2.0-OpenSSH_7.4")
    assert (s.name, s.product, s.version) == ("ssh", "OpenSSH", "7.4")


def test_openssh_with_distro_suffix():
    s = identify(2222, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
    assert (s.name, s.product, s.version) == ("ssh", "OpenSSH", "8.9p1")


def test_apache():
    banner = "HTTP/1.1 200 OK\r\nDate: x\r\nServer: Apache/2.4.29 (Ubuntu)\r\n\r\n"
    s = identify(80, banner)
    assert (s.name, s.product, s.version) == ("http", "Apache httpd", "2.4.29")


def test_nginx_without_version():
    s = identify(8080, "HTTP/1.1 404 Not Found\r\nServer: nginx\r\n\r\n")
    assert (s.name, s.product, s.version) == ("http", "nginx", None)


def test_vsftpd():
    s = identify(21, "220 (vsFTPd 3.0.3)")
    assert (s.name, s.product, s.version) == ("ftp", "vsftpd", "3.0.3")


def test_known_port_without_banner():
    s = identify(3389, None)
    assert (s.name, s.product, s.version, s.banner) == ("ms-wbt-server", None, None, None)


def test_unknown_port_keeps_banner():
    s = identify(40000, "hello")
    assert (s.name, s.product, s.version, s.banner) == (None, None, None, "hello")


def test_mariadb_is_not_mysql():
    banner = "J\x00\x00\x00\n11.7.2-MariaDB\x00\x08\x00\x00\x00mysql_native_password\x00"
    s = identify(3306, banner)
    assert (s.name, s.product, s.version) == ("mysql", "MariaDB", "11.7.2")


def test_real_mysql():
    banner = "J\x00\x00\x00\n8.0.36\x00\x08\x00\x00\x00caching_sha2_password\x00"
    s = identify(3306, banner)
    assert (s.name, s.product, s.version) == ("mysql", "MySQL", "8.0.36")


def test_openssh_for_windows():
    s = identify(22, "SSH-2.0-OpenSSH_for_Windows_8.1")
    assert (s.product, s.version) == ("OpenSSH", "8.1")


def test_proftpd_keeps_letter_suffix():
    s = identify(21, "220 ProFTPD 1.3.5e Server (Debian) [192.0.2.1]")
    assert (s.product, s.version) == ("ProFTPD", "1.3.5e")


def test_filezilla_keeps_letter_suffix():
    s = identify(21, "220-FileZilla Server version 0.9.41b beta")
    assert (s.product, s.version) == ("FileZilla ftpd", "0.9.41b")
