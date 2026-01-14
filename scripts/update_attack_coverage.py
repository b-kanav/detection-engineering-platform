import yaml
import json
from pathlib import Path
from collections import defaultdict

class AttackCoverageTracker:
    def __init__(self, rules_dir="rules"):
        self.rules_dir = rules_dir
        self.coverage = defaultdict(list)
        
        # MITRE ATT&CK Enterprise techniques (simplified)
        self.attack_matrix = {
            "initial_access": ["T1078", "T1190", "T1133", "T1566"],
            "execution": ["T1059", "T1203", "T1204", "T1106"],
            "persistence": ["T1053", "T1078", "T1098", "T1547"],
            "privilege_escalation": ["T1055", "T1068", "T1078", "T1134"],
            "defense_evasion": ["T1027", "T1070", "T1112", "T1562"],
            "credential_access": ["T1003", "T1110", "T1555", "T1558"],
            "discovery": ["T1046", "T1057", "T1083", "T1135"],
            "lateral_movement": ["T1021", "T1047", "T1550", "T1563"],
            "collection": ["T1005", "T1039", "T1113", "T1560"],
            "exfiltration": ["T1020", "T1030", "T1048", "T1567"],
            "impact": ["T1485", "T1486", "T1490", "T1496"]
        }
    
    def calculate_coverage(self):
        """Calculate detection coverage across MITRE ATT&CK"""
        for rule_file in Path(self.rules_dir).rglob("*.yml"):
            with open(rule_file, 'r') as f:
                rule = yaml.safe_load(f)
            
            # Extract ATT&CK tags
            for tag in rule.get('tags', []):
                if tag.startswith('attack.t'):
                    technique = tag.replace('attack.', '').upper()
                    self.coverage[technique].append({
                        "rule_id": rule['id'],
                        "rule_title": rule['title'],
                        "level": rule['level']
                    })
        
        return self._generate_coverage_report()
    
    def _generate_coverage_report(self):
        """Generate coverage report"""
        report = {
            "timestamp": datetime.now().isoformat(),
            "total_techniques_covered": len(self.coverage),
            "coverage_by_tactic": {},
            "gaps": [],
            "coverage_percentage": {}
        }
        
        for tactic, techniques in self.attack_matrix.items():
            covered = sum(1 for t in techniques if t in self.coverage)
            total = len(techniques)
            percentage = (covered / total) * 100
            
            report["coverage_by_tactic"][tactic] = {
                "covered": covered,
                "total": total,
                "percentage": round(percentage, 1),
                "techniques": []
            }
            
            for technique in techniques:
                if technique in self.coverage:
                    report["coverage_by_tactic"][tactic]["techniques"].append({
                        "technique": technique,
                        "covered": True,
                        "detections": self.coverage[technique]
                    })
                else:
                    report["coverage_by_tactic"][tactic]["techniques"].append({
                        "technique": technique,
                        "covered": False
                    })
                    report["gaps"].append({
                        "tactic": tactic,
                        "technique": technique,
                        "priority": "HIGH" if tactic in ["credential_access", "lateral_movement"] else "MEDIUM"
                    })
        
        # Save report
        with open("coverage/attack_coverage.json", 'w') as f:
            json.dump(report, f, indent=2)
        
        # Generate visual heatmap data
        self._generate_heatmap(report)
        
        return report
    
    def _generate_heatmap(self, report):
        """Generate ATT&CK Navigator layer"""
        navigator_layer = {
            "name": "Detection Coverage",
            "versions": {"navigator": "4.8", "layer": "4.4"},
            "domain": "enterprise-attack",
            "description": "Current detection coverage across MITRE ATT&CK",
            "techniques": []
        }
        
        for technique, detections in self.coverage.items():
            navigator_layer["techniques"].append({
                "techniqueID": technique,
                "color": "#00ff00",  # Green for covered
                "comment": f"{len(detections)} detection(s)",
                "enabled": True
            })
        
        with open("coverage/attack_navigator_layer.json", 'w') as f:
            json.dump(navigator_layer, f, indent=2)

if __name__ == "__main__":
    from datetime import datetime
    
    tracker = AttackCoverageTracker()
    report = tracker.calculate_coverage()
    
    print(f"Total techniques covered: {report['total_techniques_covered']}")
    print("\nCoverage by tactic:")
    for tactic, data in report['coverage_by_tactic'].items():
        print(f"  {tactic}: {data['percentage']}% ({data['covered']}/{data['total']})")
    
    print(f"\nGaps identified: {len(report['gaps'])}")
