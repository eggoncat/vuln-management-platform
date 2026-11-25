# "Product version" -> (service port, [CVEs affecting that exact version])
# Port 0 = local issue, no network service.
# Written from memory: verify each CVE's affected versions on nvd.nist.gov.
SOFTWARE = {
    "OpenSSH 9.2p1": (22, ["CVE-2024-6387", "CVE-2023-48795", "CVE-2023-38408",
                           "CVE-2023-51385", "CVE-2023-51384", "CVE-2025-26465"]),
    "OpenSSH 9.6p1": (22, ["CVE-2024-6387", "CVE-2025-26465", "CVE-2025-26466"]),
    "OpenSSH 8.7p1": (22, ["CVE-2024-6387", "CVE-2023-48795", "CVE-2023-38408",
                           "CVE-2023-51385", "CVE-2023-51384", "CVE-2021-41617",
                           "CVE-2025-26465"]),  # 41617 needs AuthorizedKeysCommand set
    "Apache HTTP Server 2.4.49": (80, ["CVE-2021-41773", "CVE-2021-42013", "CVE-2021-44790",
                                       "CVE-2021-44224", "CVE-2022-22720", "CVE-2022-31813"]),
    "Apache HTTP Server 2.4.50": (80, ["CVE-2021-42013", "CVE-2021-44790", "CVE-2021-44224",
                                       "CVE-2022-22720", "CVE-2022-31813"]),
    "nginx 1.20.0": (80, ["CVE-2021-23017", "CVE-2022-41741", "CVE-2022-41742"]),  # 4174x need the mp4 module
    "OpenSSL 1.0.2k": (443, ["CVE-2020-1968", "CVE-2022-0778", "CVE-2017-3735",
                             "CVE-2018-0739", "CVE-2019-1559", "CVE-2020-1971",
                             "CVE-2023-0286"]),
    "Apache Tomcat 9.0.30": (8080, ["CVE-2020-1938", "CVE-2020-1935", "CVE-2020-9484",
                                    "CVE-2020-11996", "CVE-2020-13934", "CVE-2020-13935"]),
    "Jenkins 2.440": (8080, ["CVE-2024-23897", "CVE-2024-23898", "CVE-2024-43044"]),
    "Apache Log4j 2.14.1": (8080, ["CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105",
                                   "CVE-2021-44832"]),
    "Spring Framework 5.3.17": (8080, ["CVE-2022-22965", "CVE-2022-22968", "CVE-2022-22970",
                                       "CVE-2022-22971", "CVE-2023-20861", "CVE-2023-20863"]),
    "PostgreSQL 15.2": (5432, ["CVE-2023-2454", "CVE-2023-2455", "CVE-2023-5868",
                               "CVE-2023-5869", "CVE-2023-5870", "CVE-2023-39417",
                               "CVE-2024-0985"]),
    "PostgreSQL 16.0": (5432, ["CVE-2023-5868", "CVE-2023-5869", "CVE-2023-5870",
                               "CVE-2024-0985"]),
    "sudo 1.9.5p1": (0, ["CVE-2021-3156", "CVE-2023-22809", "CVE-2023-28486",
                         "CVE-2023-28487"]),
    "Windows SMBv1": (445, ["CVE-2017-0143", "CVE-2017-0144", "CVE-2017-0145",
                            "CVE-2017-0146", "CVE-2017-0148"]),
    "Windows Print Spooler": (445, ["CVE-2021-34527", "CVE-2021-1675", "CVE-2021-36958",
                                    "CVE-2020-1048"]),
    "Windows Remote Desktop Services": (3389, ["CVE-2019-1181", "CVE-2019-1182"]),
}

# A few CVEs use a different port from the rest of their product
PORT_OVERRIDES = {
    "CVE-2020-1938": 8009,   # Ghostcat is on Tomcat's AJP port
    "CVE-2020-1935": 8009,
}

# Default OpenSSH package version for each Linux OS in the demo
OPENSSH_BY_OS = {
    "Debian 12": "OpenSSH 9.2p1",
    "Ubuntu 24.04": "OpenSSH 9.6p1",
    "RHEL 9": "OpenSSH 8.7p1",
}

WEB_SERVERS = ["Apache HTTP Server 2.4.49", "Apache HTTP Server 2.4.50", "nginx 1.20.0"]
API_STACKS = ["Apache Tomcat 9.0.30", "Jenkins 2.440", "Apache Log4j 2.14.1", "Spring Framework 5.3.17"]
DB_SERVERS = ["PostgreSQL 15.2", "PostgreSQL 16.0"]
WINDOWS_STACK = ["Windows SMBv1", "Windows Print Spooler", "Windows Remote Desktop Services"]