from sigma.collection import SigmaCollection
from sigma.backends.splunk import SplunkBackend
from sigma.backends.microsoft365defender import Microsoft365DefenderBackend
import yaml
import os
from pathlib import Path

class DetectionConverter:
    def __init__(self, rules_dir="rules", output_dir="converted_queries"):
        self.rules_dir = rules_dir
        self.output_dir = output_dir
        Path(output_dir).mkdir(parents=True, exist_ok=True)
    
    def convert_all_rules(self):
        """Convert all Sigma rules to multiple platforms"""
        results = {
            "splunk": [],
            "sentinel": [],
            "crowdstrike": []
        }
        
        for rule_file in Path(self.rules_dir).rglob("*.yml"):
            try:
                with open(rule_file, 'r') as f:
                    rule_content = f.read()
                
                # Parse Sigma rule
                sigma_collection = SigmaCollection.from_yaml(rule_content)
                
                # Convert to Splunk SPL
                splunk_query = self._convert_to_splunk(sigma_collection, rule_file)
                results["splunk"].append(splunk_query)
                
                # Convert to Microsoft Sentinel KQL
                sentinel_query = self._convert_to_sentinel(sigma_collection, rule_file)
                results["sentinel"].append(sentinel_query)
                
                # Convert to CrowdStrike (custom format)
                crowdstrike_query = self._convert_to_crowdstrike(sigma_collection, rule_file)
                results["crowdstrike"].append(crowdstrike_query)
                
            except Exception as e:
                print(f"Error converting {rule_file}: {e}")
        
        self._save_converted_queries(results)
        return results
    
    def _convert_to_splunk(self, sigma_collection, rule_file):
        """Convert to Splunk SPL"""
        backend = SplunkBackend()
        
        for rule in sigma_collection.rules:
            spl_query = backend.convert_rule(rule)[0]
            
            # Build complete Splunk search with metadata
            complete_query = f"""
# Rule: {rule.title}
# ID: {rule.id}
# MITRE ATT&CK: {', '.join(rule.tags)}
# Severity: {rule.level}

index=windows sourcetype=WinEventLog:Security OR sourcetype=WinEventLog:Sysmon
{spl_query}
| eval rule_id="{rule.id}"
| eval rule_title="{rule.title}"
| eval severity="{rule.level}"
| eval mitre_tactics="{','.join([t for t in rule.tags if t.startswith('attack.')])}"
| table _time, ComputerName, User, Image, CommandLine, rule_title, severity
"""
            
            # Save individual SPL file
            output_file = f"{self.output_dir}/splunk/{rule.id}.spl"
            Path(output_file).parent.mkdir(parents=True, exist_ok=True)
            with open(output_file, 'w') as f:
                f.write(complete_query)
            
            return {
                "rule_id": str(rule.id),
                "title": rule.title,
                "query": complete_query,
                "file": output_file
            }
    
    def _convert_to_sentinel(self, sigma_collection, rule_file):
        """Convert to Microsoft Sentinel KQL"""
        backend = Microsoft365DefenderBackend()
        
        for rule in sigma_collection.rules:
            kql_query = backend.convert_rule(rule)[0]
            
            # Build complete KQL with metadata
            complete_query = f"""
// Rule: {rule.title}
// ID: {rule.id}
// MITRE ATT&CK: {', '.join(rule.tags)}
// Severity: {rule.level}

{kql_query}
| extend RuleId = "{rule.id}"
| extend RuleTitle = "{rule.title}"
| extend Severity = "{rule.level}"
| extend MitreTactics = "{','.join([t for t in rule.tags if t.startswith('attack.')])}"
| project TimeGenerated, Computer, AccountName, ProcessCommandLine, RuleTitle, Severity
"""
            
            # Save individual KQL file
            output_file = f"{self.output_dir}/sentinel/{rule.id}.kql"
            Path(output_file).parent.mkdir(parents=True, exist_ok=True)
            with open(output_file, 'w') as f:
                f.write(complete_query)
            
            return {
                "rule_id": str(rule.id),
                "title": rule.title,
                "query": complete_query,
                "file": output_file
            }
    
    def _convert_to_crowdstrike(self, sigma_collection, rule_file):
        """Convert to CrowdStrike Event Search syntax"""
        for rule in sigma_collection.rules:
            # CrowdStrike uses a specific query language
            # This is a simplified example - real conversion would be more complex
            cs_query = f"""
event_simpleName=ProcessRollup2 
(ImageFileName=*procdump* OR ImageFileName=*rundll32*) 
(CommandLine=*lsass* OR CommandLine=*MiniDump*)
| eval rule_id="{rule.id}"
| eval rule_title="{rule.title}"
| eval severity="{rule.level}"
"""
            
            output_file = f"{self.output_dir}/crowdstrike/{rule.id}.txt"
            Path(output_file).parent.mkdir(parents=True, exist_ok=True)
            with open(output_file, 'w') as f:
                f.write(cs_query)
            
            return {
                "rule_id": str(rule.id),
                "title": rule.title,
                "query": cs_query,
                "file": output_file
            }
    
    def _save_converted_queries(self, results):
        """Save summary of all conversions"""
        summary_file = f"{self.output_dir}/conversion_summary.json"
        import json
        with open(summary_file, 'w') as f:
            json.dump(results, f, indent=2)

if __name__ == "__main__":
    converter = DetectionConverter()
    results = converter.convert_all_rules()
    print(f"Converted {len(results['splunk'])} rules to Splunk")
    print(f"Converted {len(results['sentinel'])} rules to Sentinel")
    print(f"Converted {len(results['crowdstrike'])} rules to CrowdStrike")