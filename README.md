# DomainDossier

A beginner-friendly tool that builds a quick profile of a domain, to help judge an email sender after checking its header.

Built with Python and Streamlit as a learning project, with AI assistance. It is a companion to my [HeaderCheck](https://github.com/PriyaNautiyal/Headercheck) project.

**Live app:** https://domaindossier-priya.streamlit.app/

## What it does

Enter a domain, an email address or a link and DomainDossier will:

- Show how old the domain is and which registrar it uses
- Find its mail servers (MX records)
- Show its SPF and DMARC records
- Warn about points worth checking, such as a very new domain or missing email protection
- Let you download a short text report

## Why I built it

HeaderCheck can show that an email really came from a domain, but not whether the domain itself is trustworthy. DomainDossier is the next step in the check: who is behind the domain, and does it look like a real, maintained one?

## How to use it

Copy the domain from the email's From line, for example `example.com`, paste it into the app and click **Check domain**.

## Run it on your computer

1. Install Python 3.
2. Install the requirements: `pip install streamlit dnspython python-whois`
3. Run the app: `streamlit run app.py`

## How it works

- `python-whois` finds the registration date and registrar.
- `dnspython` looks up MX, SPF and DMARC records from DNS.
- Simple rules turn the results into warnings.
- Streamlit builds the web page.

## Limitations

- A new domain is not always malicious, and an old one can still be hijacked or abused.
- A domain with correct SPF and DMARC records can still be used by a scammer.
- It only reads public records. It does not check the email body, links or attachments.
- Some domains hide their registration details, so the age may show as unknown.
- A warning is a clue worth checking, not proof of a scam.

## Future ideas

- Check the domain's SSL certificate age
- Detect lookalike domains (for example, `rnybank.com` for `mybank.com`)
- Check whether an email's display name matches its domain
- Merge with HeaderCheck into one tool

## Author

Priya Nautiyal, M.Sc. Cyber Forensics student at NFSU Delhi, learning Cybersecurity.
