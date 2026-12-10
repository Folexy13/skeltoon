from __future__ import annotations

from app.models import AttackType, Impact, ImpactRequest, ImpactStep, ImpactTargetContext

ALLOWED_CONSEQUENCES: dict[AttackType, str] = {
    "credential_phishing": (
        "Fake sign-in page -> password stolen -> attacker signs in as the user -> "
        "reads email and files they can access."
    ),
    "known_malicious_link": (
        "State only what the threat-intel source reports (phishing or malware download), nothing more."
    ),
    "masquerading": (
        "If opened and run, the program executes with the user's permissions and could install software, "
        "including remote-access tools, and reach files the user can access. "
        "NEVER claim harm happens merely by viewing or previewing."
    ),
    "executable_attachment": (
        "If opened and run, the program executes with the user's permissions and could install software, "
        "including remote-access tools, and reach files the user can access. "
        "NEVER claim harm happens merely by viewing or previewing."
    ),
    "other": ("Describe only the concrete risks supported by the provided security findings."),
}


def build_allowed_stakes(ctx: ImpactTargetContext, attack_type: AttackType) -> list[str]:
    stakes: list[str] = []
    if attack_type == "credential_phishing":
        stakes.append(f"{ctx.target_name}'s email and password")
    else:
        stakes.append(f"{ctx.target_name}'s workstation and account")
    for project in ctx.projects[:3]:
        stakes.append(f"{project} Jira project")
    for space in ctx.spaces[:3]:
        stakes.append(f"{space} Confluence space")
    for group in ctx.groups[:2]:
        stakes.append(f"{group} team files")
    if len(stakes) < 2:
        stakes.append("Atlassian workspace access")
    return stakes[:6]


def build_template_impact(req: ImpactRequest) -> Impact:
    attack_type = req.threat.attack_type
    name = req.context.target_name or "Staff member"
    stakes = build_allowed_stakes(req.context, attack_type)
    primary_scope = (
        req.context.projects[0]
        if req.context.projects
        else (req.context.spaces[0] if req.context.spaces else "company files")
    )

    if attack_type == "credential_phishing":
        return Impact(
            headline="Fake sign-in page designed to steal credentials",
            attack_type="credential_phishing",
            if_clicked_steps=[
                ImpactStep(
                    title=f"{name} clicks the link",
                    body=f"The link in {req.threat.container_key} opens a lookalike sign-in screen.",
                ),
                ImpactStep(
                    title=f"{name} types their password",
                    body="Because the web address looks familiar, login credentials go to the attacker.",
                ),
                ImpactStep(
                    title="The attacker signs in as staff",
                    body=f"With the stolen password, the attacker signs into {name}'s account.",
                ),
                ImpactStep(
                    title="Company data is exposed",
                    body=f"The attacker reads email and files {name} can access, including {primary_scope}.",
                ),
            ],
            at_stake=stakes,
            staff_message=(
                f"Skeltoon blocked a lookalike link before anyone clicked it. "
                f"If you had signed in, an attacker could read your email and reach {primary_scope}."
            ),
            confidence=0.78,
        )

    if attack_type == "masquerading":
        return Impact(
            headline="Program disguised as an image or document",
            attack_type="masquerading",
            if_clicked_steps=[
                ImpactStep(
                    title=f"{name} downloads the attachment",
                    body=f"The file {req.threat.display_value} in {req.threat.container_key} looks like an ordinary document or image.",
                ),
                ImpactStep(
                    title=f"{name} opens and runs it",
                    body="Because its real extension or header is executable, the program runs with user permissions.",
                ),
                ImpactStep(
                    title="Unapproved software is installed",
                    body="The program could install software, including tools that let someone control the PC remotely.",
                ),
                ImpactStep(
                    title="Accessible company files are exposed",
                    body=f"Anything {name} can open on the device or in {primary_scope} is at risk.",
                ),
            ],
            at_stake=stakes,
            staff_message=(
                f"If opened, the program in {req.threat.display_value} would run on your computer with your access. "
                f"It could install software, including remote-access tools, and reach files you can open, like {primary_scope}."
            ),
            confidence=0.82,
        )

    if attack_type == "executable_attachment":
        return Impact(
            headline="Executable program attached to ticket",
            attack_type="executable_attachment",
            if_clicked_steps=[
                ImpactStep(
                    title=f"{name} downloads {req.threat.display_value}",
                    body=f"An executable attachment was uploaded to {req.threat.container_key}.",
                ),
                ImpactStep(
                    title="The program runs if opened",
                    body="Running the file executes code with the staff member's local permissions.",
                ),
                ImpactStep(
                    title="Device and files are put at risk",
                    body=f"It could install software, including remote-access tools, and reach {primary_scope}.",
                ),
            ],
            at_stake=stakes,
            staff_message=(
                f"Skeltoon flagged {req.threat.display_value} because it is an executable program. "
                f"If opened, it would run with your access and could reach {primary_scope}."
            ),
            confidence=0.76,
        )

    if attack_type == "known_malicious_link":
        return Impact(
            headline="Known-malicious link flagged by threat intelligence",
            attack_type="known_malicious_link",
            if_clicked_steps=[
                ImpactStep(
                    title=f"{name} opens the flagged link",
                    body=f"Security databases already list {req.threat.display_value} as malicious.",
                ),
                ImpactStep(
                    title="Phishing or malware delivery starts",
                    body="The destination is reported for credential phishing or harmful downloads.",
                ),
                ImpactStep(
                    title="Account and workspace access are threatened",
                    body=f"Compromising {name}'s session could expose {primary_scope}.",
                ),
            ],
            at_stake=stakes,
            staff_message=(
                f"Skeltoon stopped a known-malicious link in {req.threat.container_key} before anyone opened it."
            ),
            confidence=0.80,
        )

    return Impact(
        headline="Suspicious item intercepted before staff interaction",
        attack_type="other",
        if_clicked_steps=[
            ImpactStep(
                title=f"{name} interacts with the flagged item",
                body=f"The item in {req.threat.container_key} triggered multiple security signals.",
            ),
            ImpactStep(
                title="Account or device risk increases",
                body=f"Proceeding without verification could put {primary_scope} at risk.",
            ),
        ],
        at_stake=stakes,
        staff_message=(
            f"Skeltoon paused a suspicious item in {req.threat.container_key} so security can verify it first."
        ),
        confidence=0.68,
    )
