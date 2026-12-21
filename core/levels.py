LEVELS=("beginner","advanced","professional")
def normalize(v):
    v=str(v or "advanced").lower()
    return v if v in LEVELS else "advanced"
def explain(level, summary, coverage):
    if level=="beginner":
        return ["Sohaj kothay: ja pawa geche ta upore severity onujayi sajano.",
                "Age critical/high thik koro, tarpor abar scan chaliye dekho PASS hoy kina.",
                "UNKNOWN mane porikkha hoyni, nirapod na. Buijha na parle finding ta kauke pathio na, age nije confirm koro."]
    if level=="professional":
        return ["Findings ordered by severity; retest after remediation. UNKNOWN items require scoped verification."]
    return ["Review high-confidence findings first; manually confirm low-confidence items before reporting.",
            "Re-run the same command after fixes to verify PASS."]
