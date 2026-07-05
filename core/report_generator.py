from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from datetime import datetime


def calculate_risk(result):
    if result["failed_logins"] >= 10 or result["account_lockouts"] > 0:
        return "HIGH"
    if result["failed_logins"] >= 3:
        return "MEDIUM"
    return "LOW"


def draw_line(pdf, y):
    pdf.line(50, y, 545, y)


def draw_section_title(pdf, title, y):
    pdf.setFont("Helvetica-Bold", 14)
    pdf.drawString(50, y, title)
    y -= 8
    draw_line(pdf, y)
    return y - 25


def draw_key_value(pdf, label, value, y):
    pdf.setFont("Helvetica-Bold", 10)
    pdf.drawString(60, y, f"{label}:")
    pdf.setFont("Helvetica", 10)
    pdf.drawString(190, y, str(value))
    return y - 18


def new_page(pdf):
    pdf.showPage()
    return A4[1] - 50


def generate_pdf_report(result, evidence, output_path):
    pdf = canvas.Canvas(output_path, pagesize=A4)
    width, height = A4
    y = height - 50

    report_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    report_id = datetime.now().strftime("CD-%Y%m%d-%H%M%S")
    risk = calculate_risk(result)

    # Header
    pdf.setFont("Helvetica-Bold", 22)
    pdf.drawCentredString(width / 2, y, "CyberDetect")

    y -= 28
    pdf.setFont("Helvetica", 13)
    pdf.drawCentredString(width / 2, y, "Digital Forensics Investigation Report")

    y -= 25
    draw_line(pdf, y)

    y -= 35
    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(50, y, f"Report ID: {report_id}")

    y -= 20
    pdf.setFont("Helvetica", 10)
    pdf.drawString(50, y, f"Generated On: {report_time}")

    # Evidence Information
    y -= 40
    y = draw_section_title(pdf, "Evidence Information", y)

    y = draw_key_value(pdf, "Evidence File", evidence["file_name"], y)
    y = draw_key_value(pdf, "File Size", f"{evidence['file_size']} MB", y)
    y = draw_key_value(pdf, "Evidence Status", "VERIFIED", y)

    pdf.setFont("Helvetica-Bold", 10)
    pdf.drawString(60, y, "SHA-256:")
    y -= 15
    pdf.setFont("Courier", 8)
    pdf.drawString(60, y, evidence["sha256"])

    # Summary
    y -= 40
    y = draw_section_title(pdf, "Investigation Summary", y)

    summary = [
        ("Total Events", result["total_records"]),
        ("Successful Logins", result["successful_logins"]),
        ("Failed Logins", result["failed_logins"]),
        ("Logoffs", result["logoffs"]),
        ("Account Lockouts", result["account_lockouts"]),
        ("Risk Level", risk),
    ]

    for label, value in summary:
        y = draw_key_value(pdf, label, value, y)

    # Security Assessment
    y -= 20
    y = draw_section_title(pdf, "Security Assessment", y)

    pdf.setFont("Helvetica", 10)

    if risk == "HIGH":
        assessment = [
            "Multiple suspicious authentication events were detected.",
            "Possible brute-force or unauthorized access attempt should be investigated.",
            "Immediate review of user accounts and source systems is recommended."
        ]
    elif risk == "MEDIUM":
        assessment = [
            "Some failed authentication activity was detected.",
            "No account lockout was observed.",
            "Further monitoring is recommended."
        ]
    else:
        assessment = [
            "No major authentication risk was detected from the analyzed log.",
            "Failed login activity appears limited.",
            "Routine monitoring is recommended."
        ]

    for line in assessment:
        pdf.drawString(60, y, f"- {line}")
        y -= 16

    # Timeline Summary
    y -= 20
    y = draw_section_title(pdf, "Timeline Summary", y)

    timeline = result.get("timeline_events", [])

    if timeline:
        y = draw_key_value(pdf, "First Timeline Event", timeline[0]["time"], y)
        y = draw_key_value(pdf, "Latest Timeline Event", timeline[-1]["time"], y)
        y = draw_key_value(pdf, "Timeline Events", len(timeline), y)
    else:
        pdf.setFont("Helvetica", 10)
        pdf.drawString(60, y, "No timeline events found.")
        y -= 20

    # Failed Login Details
    if y < 180:
        y = new_page(pdf)

    y -= 25
    y = draw_section_title(pdf, "Failed Login Events", y)

    failed_events = result.get("failed_login_details", [])

    if not failed_events:
        pdf.setFont("Helvetica", 10)
        pdf.drawString(60, y, "No failed login events found.")
        y -= 20
    else:
        for index, item in enumerate(failed_events[:10], start=1):
            if y < 170:
                y = new_page(pdf)

            pdf.setFont("Helvetica-Bold", 11)
            pdf.drawString(60, y, f"Failed Login Event #{index}")
            y -= 18

            y = draw_key_value(pdf, "Time", item.get("time", "N/A"), y)
            y = draw_key_value(pdf, "Computer", item.get("computer", "N/A"), y)
            y = draw_key_value(pdf, "Username", item.get("username", "Unknown"), y)
            y = draw_key_value(pdf, "IP Address", item.get("ip_address", "N/A"), y)
            y = draw_key_value(pdf, "Logon Type", item.get("logon_type", "N/A"), y)
            y = draw_key_value(pdf, "Failure Reason", item.get("reason", "N/A"), y)

            y -= 8
            draw_line(pdf, y)
            y -= 22

    # Footer
    if y < 100:
        y = new_page(pdf)

    y -= 30
    draw_line(pdf, y)
    y -= 18
    pdf.setFont("Helvetica", 9)
    pdf.drawCentredString(
        width / 2,
        y,
        "Report generated automatically by CyberDetect - Digital Forensics Investigation Tool"
    )

    y -= 15
    pdf.drawCentredString(width / 2, y, "End of Report")

    pdf.save()