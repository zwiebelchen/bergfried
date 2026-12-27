# Security

**Reporting a vulnerability:** please use *Security ▸ Report a vulnerability* of this repository on GitHub, not a public issue. If the
button is missing, open an issue without details and ask for a private contact.

Please describe the version (*System ▸ Firmware ▸ Plugins*), the settings needed and what an attacker gains. This is a project of
volunteers: there is no guaranteed response time and no paid support.

**Supported:** the versions currently in the package repository. Fixes appear as new versions there, `bergfried-rollback` keeps up to three
earlier ones.

**Releases:** there are no fixed dates. Every version is built and tested automatically, installed on a real OPNsense in a virtual machine and tried
there (workflow *opnsense*, its page shows the results of each run). A version is only published when the tests of the packages pass; the test on
OPNsense runs with the published packages afterwards. How to go back, and how to update a cluster, is in the manual.

**What the project does**

* Packages are built from this repository by GitHub Actions on FreeBSD and the repository is signed.
* A software bill of materials (CycloneDX) is published next to the packages.
* Known vulnerabilities are looked up every day (workflow *security*): in the pinned dependencies in Rust and Go, in nDPI, in dnsdist and its
  libraries, and in the packages of OPNsense that the plugins need, with everything they depend on (Python, PHP, Squid, Suricata, ClamAV ...).
  The workflow fails when something that we ship is affected. For packages of OPNsense it only shows a list, their updates come from there.
* Every report of the test on OPNsense names the commit that the packages were built from (`commit.txt` next to the packages).
* Services that read data of others run as `nobody`; PDF files are read by a process without rights (Capsicum).

**Not covered here:** OPNsense, Suricata, Squid, ClamAV, Unbound and the other packages of OPNsense are used unchanged and get their
updates from OPNsense.
