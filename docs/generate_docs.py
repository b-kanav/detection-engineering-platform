from jinja2 import Template
import yaml
from pathlib import Path
import json

class DocumentationGenerator:
    def __init__(self, rules_dir="rules", output_dir="docs"):
        self.rules_dir = rules_dir
        self.output_dir = output_dir
        Path(output_dir).mkdir(parents=True, exist_ok=True)
    
    def generate_rule_documentation(self, rule_file):
        """Generate markdown documentation for a single rule"""
        with open(rule_file, 'r') as f:
            rule = yaml.safe_load(f)
        
        # Load metrics if available
        metrics_file = f"metrics/{rule['id']}.json"
        metrics = {}
        if Path(metrics_file).exists():
            with open(metrics_file, 'r') as f:
                metrics = json.load(f)
        
        template = Template("""
# {{ title }}

**Rule ID:** `{{ id }}`  
**Status:** {{ status }}  
**Level:** {{ level }}  
**Author:** {{ author }}  
**Date Created:** {{ date }}  
**Last Modified:** {{ modified }}

## Description
{{ description }}

## MITRE ATT&CK Mapping
{% for tag in tags %}
- {{ tag }}
{% endfor %}

## Detection Logic

### Log Source
- **Category:** {{ logsource.category }}
- **Product:** {{ logsource.product }}

### Detection Criteria
```yaml
{{ detection | tojson(indent=2) }}
```

## Platform-Specific Queries

### Splunk SPL
```spl
{{ splunk_query }}
```

### Microsoft Sentinel KQL
```kql
{{ sentinel_query }}
```

### CrowdStrike
```
{{ crowdstrike_query }}
```

## Performance Metrics
{% if metrics %}
- **Total Alerts (7 days):** {{ metrics.total_alerts }}
- **False Positive Rate:** {{ metrics.false_positive_rate }}%
- **Precision:** {{ metrics.precision }}%
- **Health Status:** {{ metrics.health_status }}
{% else %}
*Metrics not yet collected*
{% endif %}

## Known False Positives
{% for fp in falsepositives %}
- {{ fp }}
{% endfor %}

## Response Recommendations
1. Investigate the process and command line for suspicious indicators
2. Check if the user account is authorized for administrative actions
3. Review recent authentication logs for the affected host
4. Isolate host if confirmed malicious
5. Collect memory dump for forensic analysis

## Tuning Guide
- Exclude legitimate administrative tools from scope
- Whitelist authorized security software
- Consider time-of-day restrictions for alerts
- Monitor trend over time to identify baseline

---
*Auto-generated on {{ generation_date }}*
        """)
        
        # Load converted queries
        splunk_file = f"converted_queries/splunk/{rule['id']}.spl"
        sentinel_file = f"converted_queries/sentinel/{rule['id']}.kql"
        crowdstrike_file = f"converted_queries/crowdstrike/{rule['id']}.txt"
        
        splunk_query = Path(splunk_file).read_text() if Path(splunk_file).exists() else "Not generated"
        sentinel_query = Path(sentinel_file).read_text() if Path(sentinel_file).exists() else "Not generated"
        crowdstrike_query = Path(crowdstrike_file).read_text() if Path(crowdstrike_file).exists() else "Not generated"
        
        doc = template.render(
            title=rule['title'],
            id=rule['id'],
            status=rule['status'],
            level=rule['level'],
            author=rule['author'],
            date=rule['date'],
            modified=rule['modified'],
            description=rule['description'],
            tags=rule['tags'],
            logsource=rule['logsource'],
            detection=rule['detection'],
            falsepositives=rule['falsepositives'],
            splunk_query=splunk_query,
            sentinel_query=sentinel_query,
            crowdstrike_query=crowdstrike_query,
            metrics=metrics,
            generation_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
        
        # Save documentation
        output_file = f"{self.output_dir}/{rule['id']}.md"
        with open(output_file, 'w') as f:
            f.write(doc)
        
        return output_file
    
    def generate_detection_library(self):
        """Generate master detection library index"""
        rules = []
        
        for rule_file in Path(self.rules_dir).rglob("*.yml"):
            with open(rule_file, 'r') as f:
                rule = yaml.safe_load(f)
                rules.append(rule)
        
        # Group by MITRE tactic
        tactics = {}
        for rule in rules:
            for tag in rule.get('tags', []):
                if tag.startswith('attack.'):
                    tactic = tag.split('.')[1] if '.' in tag else 'other'
                    if tactic not in tactics:
                        tactics[tactic] = []
                    tactics[tactic].append(rule)
        
        template = Template("""
# Detection Engineering Library

**Total Detections:** {{ total_rules }}  
**Last Updated:** {{ update_date }}

## Coverage by MITRE ATT&CK Tactic

{% for tactic, tactic_rules in tactics.items() %}
### {{ tactic | title }} ({{ tactic_rules | length }} detections)

| Rule | Severity | Status | Documentation |
|------|----------|--------|---------------|
{% for rule in tactic_rules %}
| {{ rule.title }} | {{ rule.level }} | {{ rule.status }} | [View]({{ rule.id }}.md) |
{% endfor %}

{% endfor %}

## Quick Stats
- **Critical Severity:** {{ stats.critical }}
- **High Severity:** {{ stats.high }}
- **Medium Severity:** {{ stats.medium }}
- **Low Severity:** {{ stats.low }}

---
*Auto-generated detection library*
        """)
        
        stats = {
            'critical': sum(1 for r in rules if r.get('level') == 'critical'),
            'high': sum(1 for r in rules if r.get('level') == 'high'),
            'medium': sum(1 for r in rules if r.get('level') == 'medium'),
            'low': sum(1 for r in rules if r.get('level') == 'low')
        }
        
        index = template.render(
            total_rules=len(rules),
            update_date=datetime.now().strftime("%Y-%m-%d"),
            tactics=tactics,
            stats=stats
        )
        
        with open(f"{self.output_dir}/README.md", 'w') as f:
            f.write(index)

if __name__ == "__main__":
    from datetime import datetime
    
    gen = DocumentationGenerator()
    
    # Generate docs for all rules
    for rule_file in Path("rules").rglob("*.yml"):
        doc_file = gen.generate_rule_documentation(rule_file)
        print(f"Generated: {doc_file}")
    
    # Generate library index
    gen.generate_detection_library()