from datetime import datetime, timezone

import dns.resolver
import streamlit as st
import whois

st.set_page_config(page_title="DomainDossier", page_icon="🌐", layout="centered")


def clean_domain(text):
    """Turn an email address or link into a plain domain."""
    text = text.strip().lower()
    for prefix in ("https://", "http://"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    text = text.split("/")[0]
    if "@" in text:
        text = text.split("@")[-1]
    return text


def get_records(name, record_type):
    """Look up DNS records. Returns a list of text values, or [] if none."""
    try:
        answers = dns.resolver.resolve(name, record_type, lifetime=5)
    except Exception:
        return []
    if record_type == "TXT":
        return ["".join(part.decode() for part in r.strings) for r in answers]
    return [str(r) for r in answers]


def get_age(domain):
    """Return (age in days, registrar). Either can be None if unavailable."""
    try:
        data = whois.whois(domain)
    except Exception:
        return None, None
    created = data.creation_date
    if isinstance(created, list):
        created = created[0]
    if created is None:
        return None, data.registrar
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - created).days, data.registrar


def analyze(domain):
    """Check a domain and return details and warnings."""
    warnings = []
    age, registrar = get_age(domain)
    mx = get_records(domain, "MX")
    spf = [t for t in get_records(domain, "TXT") if t.lower().startswith("v=spf1")]
    dmarc = [t for t in get_records("_dmarc." + domain, "TXT") if t.lower().startswith("v=dmarc1")]

    if age is None:
        warnings.append("Could not find the registration date. Some domains hide it.")
    elif age < 30:
        warnings.append(f"Domain is only {age} days old. New domains are often used in scams.")
    elif age < 180:
        warnings.append(f"Domain is fairly new ({age} days old).")
    if not mx:
        warnings.append("No mail servers (MX records) found. It may not be a real email domain.")
    if not spf:
        warnings.append("No SPF record found, so anyone can try to send email as this domain.")
    if not dmarc:
        warnings.append("No DMARC record found, so there is no policy for spoofed emails.")

    details = {
        "Domain": domain,
        "Age (days)": age if age is not None else "Unknown",
        "Registrar": registrar or "Unknown",
        "Mail servers": ", ".join(mx) or "None found",
        "SPF": spf[0] if spf else "None found",
        "DMARC": dmarc[0] if dmarc else "None found",
    }
    return details, warnings


st.title("🌐 DomainDossier")
st.caption("Look into a sender's domain after you've checked its email header.")

with st.expander("How do I use this?"):
    st.write("Copy the domain from the email's From line, for example `jobalertshub.com`. "
             "You can also paste a full email address or link.")

text = st.text_input("Domain, email address or link")
go = st.button("Check domain", type="primary")

if go:
    domain = clean_domain(text)
    if "." not in domain:
        st.error("Enter a valid domain, such as example.com.")
    else:
        with st.spinner("Looking up the domain..."):
            details, warnings = analyze(domain)

        if warnings:
            st.error(f"{len(warnings)} point(s) worth checking")
            for warning in warnings:
                st.warning(warning)
        else:
            st.success("Nothing unusual in these checks. This does not prove the domain is safe.")

        st.subheader("Domain details")
        st.table({"Field": list(details), "Value": [str(v) for v in details.values()]})

        report = "Domain Dossier\n\n" + "\n".join(f"{k}: {v}" for k, v in details.items())
        report += "\n\nPoints worth checking:\n" + ("\n".join(warnings) or "None from these checks")
        st.download_button("Download report", report, "domain_report.txt")
