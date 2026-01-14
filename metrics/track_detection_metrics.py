import json
from datetime import datetime, timedelta
import requests

class DetectionMetrics:
    def __init__(self, splunk_host, splunk_token):
        self.splunk_host = splunk_host
        self.splunk_token = splunk_token
        self.metrics = {}
    
    def collect_metrics(self, rule_id, days_back=7):
        """Collect performance metrics for a detection rule"""
        
        # Query Splunk for detection performance
        spl_query = f"""
        search index=alerts rule_id="{rule_id}"
        earliest=-{days_back}d
        | stats 
            count as total_alerts,
            dc(ComputerName) as affected_hosts,
            values(severity) as severities
        | appendcols [
            search index=alerts rule_id="{rule_id}" analyst_disposition="false_positive"
            | stats count as false_positives
        ]
        | appendcols [
            search index=alerts rule_id="{rule_id}" analyst_disposition="true_positive"
            | stats count as true_positives
        ]
        | eval false_positive_rate=round((false_positives/total_alerts)*100, 2)
        | eval precision=round((true_positives/(true_positives+false_positives))*100, 2)
        """
        
        results = self._query_splunk(spl_query)
        
        metrics = {
            "rule_id": rule_id,
            "collection_date": datetime.now().isoformat(),
            "period_days": days_back,
            "total_alerts": results.get("total_alerts", 0),
            "affected_hosts": results.get("affected_hosts", 0),
            "false_positives": results.get("false_positives", 0),
            "true_positives": results.get("true_positives", 0),
            "false_positive_rate": results.get("false_positive_rate", 0),
            "precision": results.get("precision", 0),
            "health_status": self._calculate_health(results)
        }
        
        return metrics
    
    def _calculate_health(self, results):
        """Determine detection health status"""
        fp_rate = results.get("false_positive_rate", 0)
        total_alerts = results.get("total_alerts", 0)
        
        if fp_rate > 50:
            return "CRITICAL - High false positive rate"
        elif fp_rate > 30:
            return "WARNING - Tuning recommended"
        elif total_alerts == 0:
            return "INFO - No alerts (check coverage)"
        else:
            return "HEALTHY"
    
    def _query_splunk(self, spl_query):
        """Execute Splunk query"""
        # Simplified - real implementation would use Splunk SDK
        endpoint = f"{self.splunk_host}/services/search/jobs"
        headers = {"Authorization": f"Bearer {self.splunk_token}"}
        
        # This is pseudo-code - actual Splunk API calls are more complex
        response = requests.post(
            endpoint,
            headers=headers,
            data={"search": spl_query, "output_mode": "json"}
        )
        
        return response.json()
    
    def generate_dashboard_data(self, all_rules):
        """Generate metrics for detection dashboard"""
        dashboard = {
            "timestamp": datetime.now().isoformat(),
            "total_detections": len(all_rules),
            "critical_issues": 0,
            "warnings": 0,
            "healthy": 0,
            "rules": []
        }
        
        for rule_id in all_rules:
            metrics = self.collect_metrics(rule_id)
            dashboard["rules"].append(metrics)
            
            if "CRITICAL" in metrics["health_status"]:
                dashboard["critical_issues"] += 1
            elif "WARNING" in metrics["health_status"]:
                dashboard["warnings"] += 1
            else:
                dashboard["healthy"] += 1
        
        # Save dashboard data
        with open("metrics/detection_dashboard.json", 'w') as f:
            json.dump(dashboard, f, indent=2)
        
        return dashboard
    
    def generate_tuning_recommendations(self, metrics):
        """Auto-generate tuning recommendations"""
        recommendations = []
        
        if metrics["false_positive_rate"] > 30:
            recommendations.append({
                "severity": "HIGH",
                "issue": "High false positive rate",
                "recommendation": "Add exclusions for common legitimate processes",
                "suggested_filters": [
                    "User != 'NT AUTHORITY\\SYSTEM'",
                    "Image != '*\\Windows Defender\\*'",
                    "ParentImage != 'services.exe'"
                ]
            })
        
        if metrics["total_alerts"] == 0:
            recommendations.append({
                "severity": "MEDIUM",
                "issue": "No alerts generated",
                "recommendation": "Verify log sources are flowing and detection logic is correct"
            })
        
        if metrics["affected_hosts"] > 100:
            recommendations.append({
                "severity": "LOW",
                "issue": "Wide-spread alerting",
                "recommendation": "Consider if this is baseline behavior or actual threat campaign"
            })
        
        return recommendations

# Example usage
if __name__ == "__main__":
    tracker = DetectionMetrics(
        splunk_host="https://splunk.company.com:8089",
        splunk_token="your-token-here"
    )
    
    rule_id = "a1b2c3d4-5678-90ab-cdef-1234567890ab"
    metrics = tracker.collect_metrics(rule_id)
    recommendations = tracker.generate_tuning_recommendations(metrics)
    
    print(json.dumps(metrics, indent=2))
    print(json.dumps(recommendations, indent=2))