# Microsoft Store package

This folder contains the MSIX manifest template for the packaged full-trust desktop edition.

## Store identity is required

Before producing a submission-ready package, reserve **Network Shared** in Partner Center and copy the exact values from **Product identity**:

- Package/Identity Name
- Publisher (the complete CN=... value)
- Publisher display name

Set these GitHub repository Actions variables:

- `STORE_PACKAGE_IDENTITY_NAME`
- `STORE_PUBLISHER`
- `STORE_PUBLISHER_DISPLAY_NAME`

Until these are configured, the workflow creates a clearly non-submittable preview package using placeholder identity values. Do not upload that preview to Partner Center.

## What the Store package changes

- MSIX registers Start menu integration; the app no longer writes its own desktop shortcut.
- The default shared folder is stored in the user's AppData, not beside the executable in the read-only WindowsApps install folder.
- Firewall exceptions for TCP 8080–8110 and UDP 37020 are declared in the package manifest for Private/Domain networks. The MSIX edition does not launch the elevated PowerShell firewall helper.
- The Store edition does not self-update from GitHub. Microsoft Store handles package updates.
- User settings and DPAPI-protected phone password remain in the per-user AppData folder.

The package requests full-trust desktop execution and private-network access because it provides a LAN file-sharing server. Run the Windows App Certification Kit and test two physical Windows PCs before submitting.

## Store signing

The CI job signs the package with an ephemeral self-signed certificate whose subject matches the manifest Publisher. This is for package integrity and Partner Center ingestion only; Microsoft Store re-signs accepted MSIX packages for customers. The CI certificate is not exported as an artifact and must not be used for public sideload distribution.

Official Microsoft documentation:
- https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/package-version-numbering
- https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/desktop-to-uwp-extensions
