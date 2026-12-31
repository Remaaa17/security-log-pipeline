# Investigation: how a company website was hacked in 45 minutes

**Data:** [Boss of the SOC v1](https://github.com/splunk/botsv1), a public training dataset from Splunk.
**Period:** 10 August 2016. All times are UTC.
**Attacked computer:** `192.168.250.70`, the company web server, running Joomla.

## Summary

Two addresses worked together. `40.80.148.42` scanned the website. Then `23.22.63.114` tried 412 different passwords in 90 seconds and found the right one. A little over a minute later, `40.80.148.42` logged in as `admin`, installed its own program and used a file manager on the server. Later, the web server itself downloaded a picture called `poisonivy-is-coming-for-you-batman.jpeg` from the attacker.

## Timeline

| Time | What happened | Address |
|---|---|---|
| 21:36:45 | Scanning starts | `40.80.148.42` |
| 21:45:21 | Password guessing starts | `23.22.63.114` |
| 21:46:33 | The correct password is tried | `23.22.63.114` |
| 21:46:51 | Password guessing ends | `23.22.63.114` |
| 21:48:05 | Login as `admin` with that password | `40.80.148.42` |
| 21:50:31 | PHP code is sent to the admin page as an "install package" | `40.80.148.42` |
| 21:52:27 | A file is uploaded with the file manager | `40.80.148.42` |
| 22:06:21 | The web server asks the attacker's computer for the picture | `192.168.250.70` |
| 22:19:11 | The picture is delivered (status 200) | `192.168.250.70` |
| 22:22:27 | Last request from the scanning address | `40.80.148.42` |

## 1. Who sent the most web requests?

```
index=security_logs dataset=bots source_type="stream-http" dest_ip="192.168.250.70"
| stats count min(_time) as first max(_time) as last by src_ip | sort - count
| convert ctime(first) ctime(last)
```

| Address | Requests | First | Last |
|---|---|---|---|
| `40.80.148.42` | 21,028 | 21:36:45 | 22:22:27 |
| `23.22.63.114` | 1,430 | 21:45:09 | 22:21:34 |

`40.80.148.42` sent about 460 requests a minute to 1,887 different pages. 2,009 of the answers were "page not found". No person browses like this, so it was a scanning program.

The attack detector (Suricata) confirms this. It raised 623 warnings that day, and 538 of them, of 50 different kinds, came from `40.80.148.42`:

```
index=security_logs dataset=bots category=ids_alert | stats count by message, src_ip | sort - count
```

| Warning | Count |
|---|---|
| Possible cross-site scripting (script tag in the address) | 103 |
| Acunetix Version 6 scan detected | 45 |
| Possible XXE in the request | 41 |
| Possible SQL injection (`SELECT FROM`) | 33 |
| Possible Shellshock, CVE-2014-6271 | 18 |

The warnings name the scanning program: Acunetix, a tool that tests websites for weak points. Suricata raised no warning for `23.22.63.114`, so the password guessing was visible only in the web logs. This is why it helps to join several sources.

## 2. Who guessed passwords?

```
index=security_logs dataset=bots source_type="stream-http" action=POST url="*administrator/index.php*"
| stats count as attempts min(_time) as first max(_time) as last by src_ip, user_agent
| convert ctime(first) ctime(last)
```

| Address | Program | Attempts | First | Last |
|---|---|---|---|---|
| `23.22.63.114` | `Python-urllib/2.7` | 412 | 21:45:21 | 21:46:51 |
| `40.80.148.42` | A normal browser | 19 | 21:48:05 | 22:21:11 |

The first address sent more than four attempts a second with a Python program. The second one used a browser and came back only after the guessing had ended.

## 3. Did it work?

Yes. There are three pieces of evidence:

1. **The same password.** The password in the 21:48:05 login is one of the 412 guesses. It was tried at 21:46:33.
2. **A new login right after.** `40.80.148.42` logged in as `admin` 74 seconds after the guessing ended.
3. **Admin work afterwards.** The same address then sent an install package and opened folders in the file manager, with status 200.

The status code alone does not prove it: every login attempt, right or wrong, got status 303.

```
index=security_logs dataset=bots source_type="stream-http" action=POST url="*administrator/index.php*" src_ip="40.80.148.42"
| sort _time | table _time status message
```

## 4. What did the attacker do next?

```
index=security_logs dataset=bots source_type="stream-http" src_ip="192.168.250.70" | table _time dest_ip url status
```

A web server normally answers requests. Here it made its own request to `23.22.63.114`, the address that guessed the passwords, and downloaded `poisonivy-is-coming-for-you-batman.jpeg`. This strongly suggests that the attacker controlled the server and wanted to show this picture on the website.

## Recommendations

1. Lock an account, or slow it down, after a few failed logins. Here 412 attempts were allowed.
2. Let only company addresses open the admin page.
3. Ask administrators for a second login step.
4. Stop web servers from opening connections to the internet when they do not need to.
5. Alert on password guessing. The rule in this project needs only 5 failed logins in 5 minutes.

## What this report cannot show

- **How the page looked after the attack.** The logs show the picture being downloaded, not the changed page.
- **The password itself.** NiFi hides passwords before they reach Splunk. The comparison in section 3 was made once, on the original files.
- **The name of the uploaded file.** The logs show the upload, but this project does not keep file names.
- **Everything else.** Four of the 22 log types were studied, and only one day.

## Data quality

Of 68,167 records from the four log types, 68,166 reached Splunk. One damaged IIS record had no source address and was put aside with that reason.
