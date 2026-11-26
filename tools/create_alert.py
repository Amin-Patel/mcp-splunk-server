"""
============================================================
TOOL #4: splunk_create_alert
============================================================
Project: MCP Server for Splunk
Author: Sayyed Abuzar (Team Lead)
Research: Amin (Splunk SDK + Templates)
Layer: 1 (Core Retrieval/Creation)
Status: PRODUCTION-READY ✅

Purpose: Allow Claude AI to create Splunk alerts via 
         natural language conversation.

Features:
  - Create alerts from scratch (custom SPL)
  - Create alerts from pre-built templates
  - List available templates
  - Delete alerts (cleanup utility)
  - Full validation and error handling

Example usage from Claude:
  User: "Create a brute force detection alert"
  Claude calls: create_alert_from_template("brute_force")
  
  User: "Create an alert when port 22 has >100 connections"
  Claude calls: create_splunk_alert(
      alert_name="SSH_HighTraffic",
      spl_query="index=botsv3 dest_port=22 | stats count | where count > 100",
      severity="MEDIUM",
      cron_schedule="*/10 * * * *"
  )
============================================================
"""

import json
import sys
import os

# Add parent directory to path so we can import splunk_config
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from splunk_config import connect_to_splunk
from tools.alert_templates import (
    ALERT_TEMPLATES, 
    CRON_PRESETS,
    get_template, 
    list_template_names,
    get_templates_summary
)


# ============================================================
# CONSTANTS
# ============================================================
ALERT_PREFIX = "MCP_"

# Splunk severity mapping (numeric values used by Splunk)
SEVERITY_MAP = {
    "INFO":      "1",
    "LOW":       "2",
    "MEDIUM":    "3",
    "HIGH":      "4",
    "CRITICAL":  "5",
    "FATAL":     "6"
}


# ============================================================
# MAIN FUNCTION: CREATE ALERT FROM SCRATCH
# ============================================================
def create_splunk_alert(
    alert_name: str,
    spl_query: str,
    severity: str = "MEDIUM",
    cron_schedule: str = "*/15 * * * *",
    description: str = "",
    threshold: int = 0
) -> str:
    """
    Create a new alert (saved search with alert conditions) in Splunk.
    
    CRITICAL AI INSTRUCTION:
    - alert_name should be descriptive but short (no spaces)
    - spl_query MUST be a valid SPL search
    - cron_schedule format: minute hour day month weekday
      (Example: "*/10 * * * *" = every 10 minutes)
    - severity options: INFO, LOW, MEDIUM, HIGH, CRITICAL, FATAL
    - The alert triggers when search results count > threshold
    - For common security detections, use create_alert_from_template() instead
    
    Args:
        alert_name: Short descriptive name (e.g. "BruteForce_FailedLogins")
        spl_query: The SPL search query to monitor
        severity: One of INFO/LOW/MEDIUM/HIGH/CRITICAL/FATAL
        cron_schedule: Cron expression for check frequency
        description: Optional human-readable description
        threshold: Trigger when result count exceeds this (default 0)
    
    Returns:
        JSON string with creation status and alert details
    """
    
    # ----------------------------------------------------------
    # STEP 1: INPUT VALIDATION
    # ----------------------------------------------------------
    try:
        severity_upper = severity.upper()
        if severity_upper not in SEVERITY_MAP:
            return json.dumps({
                "status": "Error",
                "message": f"Invalid severity '{severity}'. Must be one of: {list(SEVERITY_MAP.keys())}"
            })
        
        clean_name = alert_name.replace("_", "").replace("-", "")
        if not alert_name or not clean_name.isalnum():
            return json.dumps({
                "status": "Error",
                "message": "alert_name must contain only letters, numbers, underscores, hyphens"
            })
        
        # Add MCP_ prefix if not present
        full_alert_name = alert_name if alert_name.startswith(ALERT_PREFIX) else f"{ALERT_PREFIX}{alert_name}"
        
        if not spl_query or not spl_query.strip():
            return json.dumps({
                "status": "Error",
                "message": "spl_query cannot be empty"
            })
        
        # Auto-prefix with 'search' if needed
        if not spl_query.strip().startswith("|") and not spl_query.strip().lower().startswith("search"):
            spl_query = f"search {spl_query}"
        
    except Exception as e:
        return json.dumps({
            "status": "Error",
            "message": f"Validation failed: {str(e)}"
        })
    
    # ----------------------------------------------------------
    # STEP 2: CONNECT TO SPLUNK
    # ----------------------------------------------------------
    try:
        service = connect_to_splunk()
    except Exception as e:
        return json.dumps({
            "status": "Error",
            "message": f"Failed to connect to Splunk: {str(e)}"
        })
    
    # ----------------------------------------------------------
    # STEP 3: CHECK FOR DUPLICATES
    # ----------------------------------------------------------
    try:
        if full_alert_name in [s.name for s in service.saved_searches]:
            return json.dumps({
                "status": "Error",
                "message": f"Alert '{full_alert_name}' already exists. Use a different name or delete the existing one first."
            })
    except Exception as e:
        return json.dumps({
            "status": "Error",
            "message": f"Failed to check existing alerts: {str(e)}"
        })
    
    # ----------------------------------------------------------
    # STEP 4: CREATE THE ALERT
    # ----------------------------------------------------------
    try:
        new_alert = service.saved_searches.create(
            name=full_alert_name,
            search=spl_query,
            **{
                "is_scheduled": "1",
                "cron_schedule": cron_schedule,
                "alert_type": "number of events",
                "alert_comparator": "greater than",
                "alert_threshold": str(threshold),
                "alert.severity": SEVERITY_MAP[severity_upper],
                "description": description or f"MCP-created alert: {alert_name}",
                "actions": "logevent"
            }
        )
        
        return json.dumps({
            "status": "Success",
            "message": f"Alert '{full_alert_name}' created successfully",
            "alert_details": {
                "name": new_alert.name,
                "search_preview": spl_query[:100] + ("..." if len(spl_query) > 100 else ""),
                "severity": severity_upper,
                "cron_schedule": cron_schedule,
                "threshold": threshold,
                "scheduled": True
            }
        }, indent=2)
        
    except Exception as e:
        return json.dumps({
            "status": "Error",
            "message": f"Failed to create alert: {str(e)}"
        })


# ============================================================
# TEMPLATE-BASED ALERT CREATION
# ============================================================
def create_alert_from_template(template_key: str, custom_name: str = "") -> str:
    """
    Create an alert from a pre-built security template.
    
    CRITICAL AI INSTRUCTION:
    Available template keys:
    - "brute_force"      → Brute force login detection
    - "port_scan"        → Port scanning detection
    - "dns_anomaly"      → DNS exfiltration detection
    - "http_error_spike" → HTTP 5xx error spike
    - "suspicious_login" → Multi-country user login
    
    Use list_alert_templates() to see all available templates.
    
    Args:
        template_key: Key of the template to use
        custom_name: Optional custom name (overrides template default)
    
    Returns:
        JSON string with creation status
    """
    template = get_template(template_key)
    
    if not template:
        return json.dumps({
            "status": "Error",
            "message": f"Template '{template_key}' not found. Available: {list_template_names()}"
        })
    
    alert_name = custom_name if custom_name else template["name"]
    
    return create_splunk_alert(
        alert_name=alert_name,
        spl_query=template["spl_query"],
        severity=template["severity"],
        cron_schedule=template["cron_schedule"],
        description=template["description"],
        threshold=template["threshold"]
    )


# ============================================================
# LIST AVAILABLE TEMPLATES
# ============================================================
def list_alert_templates() -> str:
    """
    Return a list of all pre-built alert templates.
    Useful for Claude to know what's available before creating.
    
    Returns:
        JSON string with template summaries
    """
    summary = get_templates_summary()
    return json.dumps({
        "status": "Success",
        "total_templates": len(summary),
        "templates": summary
    }, indent=2)


# ============================================================
# DELETE ALERT (Cleanup Utility)
# ============================================================
def delete_splunk_alert(alert_name: str) -> str:
    """
    Delete an alert from Splunk (cleanup utility).
    
    Args:
        alert_name: Name of the alert to delete (with or without MCP_ prefix)
    
    Returns:
        JSON string with deletion status
    """
    full_alert_name = alert_name if alert_name.startswith(ALERT_PREFIX) else f"{ALERT_PREFIX}{alert_name}"
    
    try:
        service = connect_to_splunk()
        
        if full_alert_name not in [s.name for s in service.saved_searches]:
            return json.dumps({
                "status": "Error",
                "message": f"Alert '{full_alert_name}' does not exist"
            })
        
        service.saved_searches.delete(full_alert_name)
        
        return json.dumps({
            "status": "Success",
            "message": f"Alert '{full_alert_name}' deleted successfully"
        })
        
    except Exception as e:
        return json.dumps({
            "status": "Error",
            "message": f"Failed to delete alert: {str(e)}"
        })


# ============================================================
# STANDALONE TEST (run directly for testing)
# ============================================================
if __name__ == "__main__":
    if not os.getenv("SPLUNK_USERNAME"):
        print("⚠️ Setting test credentials for standalone run...")
        os.environ["SPLUNK_USERNAME"] = "LightDevil"
        os.environ["SPLUNK_PASSWORD"] = "********Az06"
    print("=" * 60)
    print("TESTING: splunk_create_alert (Production Version)")
    print("=" * 60)
    
    # Test 1: List available templates
    print("\n[Test 1] Listing available templates...")
    print(list_alert_templates())
    
    # Test 2: Create alert from template
    print("\n[Test 2] Creating alert from 'brute_force' template...")
    print(create_alert_from_template("brute_force"))
    
    # Test 3: Create custom alert
    print("\n[Test 3] Creating custom alert...")
    print(create_splunk_alert(
        alert_name="CustomTest_Demo",
        spl_query="index=botsv3 | stats count",
        severity="LOW",
        cron_schedule="*/30 * * * *",
        description="Demo custom alert"
    ))
    
    # Test 4: Cleanup
    print("\n[Test 4] Cleaning up test alerts...")
    print(delete_splunk_alert("MCP_BruteForce_FailedLogins"))
    print(delete_splunk_alert("CustomTest_Demo"))
    
    print("\n" + "=" * 60)
    print("TESTING COMPLETE")
    print("=" * 60)