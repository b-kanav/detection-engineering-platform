import subprocess
import yaml
import json
from datetime import datetime

class DetectionTester:
    def __init__(self, rule_path):
        with open(rule_path, 'r') as f:
            self.rule = yaml.safe_load(f)
        self.test_results = []
    
    def test_true_positive(self):
        """Simulate attack scenarios that SHOULD trigger"""
        test_cases = [
            {
                "name": "Procdump LSASS dump",
                "event": {
                    "EventID": 4688,
                    "Image": "C:\\Tools\\procdump.exe",
                    "CommandLine": "procdump.exe -ma lsass.exe lsass.dmp",
                    "User": "DOMAIN\\attacker"
                },
                "expected": "ALERT"
            },
            {
                "name": "Rundll32 comsvcs MiniDump",
                "event": {
                    "EventID": 4688,
                    "Image": "C:\\Windows\\System32\\rundll32.exe",
                    "CommandLine": "rundll32.exe comsvcs.dll MiniDump 652 lsass.dmp full",
                    "User": "DOMAIN\\attacker"
                },
                "expected": "ALERT"
            },
            {
                "name": "Process accessing LSASS",
                "event": {
                    "EventID": 10,  # Process Access
                    "SourceImage": "C:\\Temp\\evil.exe",
                    "TargetImage": "C:\\Windows\\System32\\lsass.exe",
                    "GrantedAccess": "0x1010"
                },
                "expected": "ALERT"
            }
        ]
        
        for test in test_cases:
            result = self._evaluate_detection(test["event"])
            self.test_results.append({
                "test": test["name"],
                "type": "TRUE_POSITIVE",
                "expected": test["expected"],
                "actual": result,
                "passed": result == "ALERT"
            })
    
    def test_false_positive(self):
        """Benign activities that should NOT trigger"""
        test_cases = [
            {
                "name": "Windows Defender scan",
                "event": {
                    "EventID": 4688,
                    "Image": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe",
                    "CommandLine": "MsMpEng.exe",
                    "User": "NT AUTHORITY\\SYSTEM"
                },
                "expected": "NO_ALERT"
            },
            {
                "name": "Normal user process",
                "event": {
                    "EventID": 4688,
                    "Image": "C:\\Program Files\\Google\\Chrome\\chrome.exe",
                    "CommandLine": "chrome.exe",
                    "User": "DOMAIN\\normaluser"
                },
                "expected": "NO_ALERT"
            }
        ]
        
        for test in test_cases:
            result = self._evaluate_detection(test["event"])
            self.test_results.append({
                "test": test["name"],
                "type": "FALSE_POSITIVE_CHECK",
                "expected": test["expected"],
                "actual": result,
                "passed": result == "NO_ALERT"
            })
    
    def _evaluate_detection(self, event):
        """Simulate detection logic evaluation"""
        # Check if event matches detection criteria
        image = event.get("Image", "").lower()
        cmdline = event.get("CommandLine", "").lower()
        target = event.get("TargetImage", "").lower()
        
        # Selection process logic
        process_match = (
            any(proc in image for proc in ['procdump.exe', 'rundll32.exe', 'comsvcs.dll']) and
            any(term in cmdline for term in ['lsass', 'minidump'])
        )
        
        # Selection target logic
        target_match = 'lsass.exe' in target
        
        return "ALERT" if (process_match or target_match) else "NO_ALERT"
    
    def generate_report(self):
        """Generate test report"""
        passed = sum(1 for t in self.test_results if t["passed"])
        total = len(self.test_results)
        
        report = {
            "rule_id": self.rule["id"],
            "rule_title": self.rule["title"],
            "timestamp": datetime.now().isoformat(),
            "total_tests": total,
            "passed": passed,
            "failed": total - passed,
            "success_rate": f"{(passed/total)*100:.1f}%",
            "results": self.test_results
        }
        
        return report

# Run tests
if __name__ == "__main__":
    tester = DetectionTester("rules/credential_access/lsass_dump_detection.yml")
    tester.test_true_positive()
    tester.test_false_positive()
    
    report = tester.generate_report()
    print(json.dumps(report, indent=2))
    
    # Exit with error if tests failed
    if report["failed"] > 0:
        exit(1)