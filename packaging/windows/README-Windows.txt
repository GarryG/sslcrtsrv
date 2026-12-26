sslcrtsrv client for Windows
============================

scs-client.exe is the sslcrtsrv client built as a self-contained program
(no Python installation needed). Windows 10 / Windows Server 2016 or newer,
64-bit. The full documentation is the sslcrtsrv Manual, section "Windows client".

Install (elevated PowerShell, in this folder)
---------------------------------------------
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -AddToPath

  - program:        C:\Program Files\sslcrtsrv\scs-client\scs-client.exe
  - configuration:  C:\ProgramData\sslcrtsrv\client_config.json
  - client keys:    C:\ProgramData\sslcrtsrv\ (SYSTEM and Administrators only)

The executable is not code-signed; SmartScreen may warn when it starts.

Set up
------
    scs-client init --server-host certs.example.com --registration-secret <secret>
    scs-client register
    scs-client request www.example.com

Retrieve as PFX (for IIS and other Windows services)
---------------------------------------------------
    scs-client retrieve www.example.com --pfx C:\certs\www.pfx ^
        --exec "powershell -NoProfile -File C:\certs\bind-iis.ps1"

The PFX holds key, certificate and intermediate. It is unencrypted unless a
password is given with --pfx-password-file FILE or the environment variable
SSLCRTSRV_PFX_PASSWORD; access to the file is limited to SYSTEM,
Administrators and the user who ran scs-client. --exec runs through cmd.exe
and gets the new certificate's thumbprint in %SSLCRTSRV_CERT_THUMBPRINT%.

Scheduled renewal
-----------------
    & 'C:\Program Files\sslcrtsrv\register-task.ps1' -Name www `
        -Arguments 'retrieve www.example.com --pfx C:\certs\www.pfx --exec "..."'

registers a daily task \sslcrtsrv\www running as SYSTEM.

Update
------
Unpack the new zip and run install.ps1 again; the configuration is kept.
`scs-client update` can download the package offered by the server
(sslcrtsrv-client-windows); install it the same way, since the running
scs-client.exe cannot replace itself.

Uninstall
---------
    & 'C:\Program Files\sslcrtsrv\uninstall.ps1'            (keeps C:\ProgramData\sslcrtsrv)
    & 'C:\Program Files\sslcrtsrv\uninstall.ps1' -RemoveData
