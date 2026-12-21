GUIDES = {
    "clicked_link": ["Close the page and do not download anything else.", "Run a security scan and update your device.", "Change passwords if you entered them, using the official app or website."],
    "shared_otp": ["Contact your bank or payment provider immediately.", "Ask them to secure the account and review recent transactions.", "Preserve the message, sender, and transaction evidence."],
    "shared_upi_pin": ["Contact your bank and UPI provider immediately.", "Block or reset the affected payment credentials through official channels.", "Report financial fraud to 1930 in India."],
    "entered_credentials": ["Change the exposed password from the official website or app.", "Enable multi-factor authentication where available.", "Check account sessions and recent activity."],
    "transferred_money": ["Contact your bank immediately and request a fraud hold or recall.", "Report the incident to 1930 in India.", "Submit a report at https://cybercrime.gov.in/ and preserve transaction IDs."],
    "installed_app": ["Disconnect the device from sensitive accounts if possible.", "Uninstall the suspicious app and run a security scan.", "Change important passwords from a separate trusted device."],
}


def get_rescue_guide(incident: str) -> dict:
    key = incident.lower().strip().replace(" ", "_")
    return {"incident": key, "actions": GUIDES.get(key, ["Do not interact further with the message or link.", "Contact the affected service through its official support channel.", "Preserve screenshots, URLs, sender details, and transaction evidence."]), "helpline": "1930", "portal": "https://cybercrime.gov.in/", "disclaimer": "This is general safety guidance; contact your bank, provider, or local authorities for urgent help."}

