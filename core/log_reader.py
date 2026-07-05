from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET


FAILURE_REASONS = {
    "%%2304": "Bad username or password",
    "%%2305": "Account currently disabled",
    "%%2307": "Account locked or restricted",
}

LOGON_TYPES = {
    "2": "Interactive login",
    "3": "Network login",
    "4": "Batch login",
    "5": "Service login",
    "7": "Unlock workstation",
    "10": "Remote desktop login",
    "11": "Cached interactive login",
}


def extract_event_data(root, namespace):
    data = {}

    for item in root.findall(".//ev:EventData/ev:Data", namespace):
        name = item.attrib.get("Name")
        value = item.text if item.text else ""

        if name:
            data[name] = value

    return data


def decode_failure_reason(code):
    return FAILURE_REASONS.get(code, code)


def decode_logon_type(code):
    return LOGON_TYPES.get(code, f"Unknown ({code})")


def decode_ip(ip):
    if ip == "127.0.0.1":
        return "127.0.0.1 (Localhost)"
    if ip == "::1":
        return "::1 (Localhost)"
    if ip == "-" or ip == "":
        return "Not available"
    return ip


def read_log_file(file_path, progress_callback=None):
    result = {
        "successful_logins": 0,
        "failed_logins": 0,
        "logoffs": 0,
        "account_lockouts": 0,
        "total_records": 0,
        "failed_login_details": [],
        "timeline_events": []
    }

    try:
        with Evtx(file_path) as log:
            records = list(log.records())
            total = len(records)

            namespace = {
                "ev": "http://schemas.microsoft.com/win/2004/08/events/event"
            }

            for index, record in enumerate(records, start=1):
                result["total_records"] += 1

                xml_data = record.xml()
                root = ET.fromstring(xml_data)

                event_id_element = root.find(".//ev:EventID", namespace)
                time_element = root.find(".//ev:TimeCreated", namespace)
                computer_element = root.find(".//ev:Computer", namespace)

                if event_id_element is None:
                    continue

                event_id = event_id_element.text
                time_created = (
                    time_element.attrib.get("SystemTime", "")
                    if time_element is not None else ""
                )
                computer = computer_element.text if computer_element is not None else ""

                event_data = extract_event_data(root, namespace)

                username = (
                    event_data.get("TargetUserName")
                    or event_data.get("SubjectUserName")
                    or "-"
                )

                if event_id == "4624":
                    result["successful_logins"] += 1
                    result["timeline_events"].append({
                        "time": time_created,
                        "event_id": event_id,
                        "activity": "Successful login",
                        "username": username,
                        "computer": computer
                    })

                elif event_id == "4625":
                    result["failed_logins"] += 1

                    failure_code = event_data.get("FailureReason", "")
                    logon_type_code = event_data.get("LogonType", "")
                    ip_address = event_data.get("IpAddress", "")

                    result["failed_login_details"].append({
                        "time": time_created,
                        "computer": computer,
                        "username": event_data.get("TargetUserName", ""),
                        "ip_address": decode_ip(ip_address),
                        "logon_type": decode_logon_type(logon_type_code),
                        "reason": decode_failure_reason(failure_code)
                    })

                    result["timeline_events"].append({
                        "time": time_created,
                        "event_id": event_id,
                        "activity": "Failed login",
                        "username": event_data.get("TargetUserName", ""),
                        "computer": computer
                    })

                elif event_id == "4634":
                    result["logoffs"] += 1
                    result["timeline_events"].append({
                        "time": time_created,
                        "event_id": event_id,
                        "activity": "User logoff",
                        "username": username,
                        "computer": computer
                    })

                elif event_id == "4740":
                    result["account_lockouts"] += 1
                    result["timeline_events"].append({
                        "time": time_created,
                        "event_id": event_id,
                        "activity": "Account lockout",
                        "username": username,
                        "computer": computer
                    })

                if progress_callback:
                    progress = int((index / total) * 100)
                    progress_callback(progress, index, total)

        return {
            "status": "success",
            **result
        }

    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }