# Security

**Reporting a vulnerability:** please use *Security ▸ Report a vulnerability* of this repository on GitHub, not a public issue. If the
button is missing, open an issue without details and ask for a private contact.

Please describe the version (*System ▸ Firmware ▸ Plugins*), the settings needed and what an attacker gains. This is a project of
volunteers: there is no guaranteed response time and no paid support.

**Supported:** the versions currently in the package repository. Fixes appear as new versions there, `bergfried-rollback` keeps up to three
earlier ones.

**What the project does**

* Packages are built from this repository by GitHub Actions on FreeBSD and the repository is signed.
* A software bill of materials (CycloneDX) is published next to the packages.
* Dependencies in Rust and Go are pinned and checked for known vulnerabilities every day (workflow *security*).
* Services that read data of others run as `nobody`; PDF files are read by a process without rights (Capsicum).

**Not covered here:** OPNsense, Suricata, Squid, ClamAV, Unbound and the other packages of OPNsense are used unchanged and get their
updates from OPNsense.
