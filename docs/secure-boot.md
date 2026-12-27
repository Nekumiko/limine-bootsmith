# Secure Boot

Install `sbsigntools` for `sbsign` and `sbverify`. When Bootsmith detects
Secure Boot on the target installation, it enrolls the config hash in the loader and
signs the EFI image. It uses the standard sbctl key pair or the key and
certificate in `[enrollment]`. Signature verification checks that certificate.
Administrators must establish firmware trust separately. Bootsmith never
provisions firmware keys. An enrolled installation keeps signing when the
firmware policy is disabled or unreadable. UKI builds use the enrollment
signer by default. Configure `[uki_signing]` to use a separate key pair.

[Install the loader](installation.md) · [Signing settings](settings.md#signing)

[All guides](README.md) · [Command reference](commands.md)
