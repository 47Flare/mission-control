"""Heuristic staged-content scan; never prints matched values."""
import re,subprocess,sys
rules={
 'private-key':re.compile(rb'-----BEGIN (?:[A-Z ]*PRIVATE KEY|OPENSSH PRIVATE KEY)-----'),
 'google-oauth-client':re.compile(rb'[0-9]{10,}-[A-Za-z0-9_-]{20,}\.apps\.googleusercontent\.com'),
 'aws-access-key':re.compile(rb'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
 'github-token':re.compile(rb'\b(?:ghp_|github_pat_)[A-Za-z0-9_]{20,}\b'),
 'secret-literal':re.compile(rb'''(?i)(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*["'][^"'\s]{8,}'''),
}
emails=re.compile(rb'[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}',re.I)
def git(*args):return subprocess.run(['git',*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True).stdout
if sys.argv[1:]!=['--staged']:raise SystemExit('Usage: python dev/check_secrets.py --staged')
paths=git('diff','--cached','--name-only','--diff-filter=ACM','-z').split(b'\0');problems=[];checked=0
for raw in paths:
 if not raw:continue
 path=raw.decode('utf-8');data=git('show',':'+path);checked+=1
 if b'\0' in data:problems.append((path,'binary file; review manually'));continue
 for label,pat in rules.items():
  if pat.search(data):problems.append((path,label))
 for match in emails.findall(data):
  if not match.lower().endswith((b'.example',b'.test',b'.invalid')):problems.append((path,'non-fixture email'))
if problems:
 for path,label in sorted(set(problems)):print(path+': '+label)
 raise SystemExit('Review required; no match values printed.')
print('Staged scan passed for',checked,'text files; heuristic only, not proof of absence.')
