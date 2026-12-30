"""Start the simulation with sample data. Usage: python demo.py

Uses its own database (demo_data/), recreated on every run. Redis, Celery,
and the PDF service are not needed. The password is generated fresh.
"""
import os
import secrets
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parent / "demo_data"
DEMO_DIR.mkdir(exist_ok=True)
DB_FILE = DEMO_DIR / "demo.db"
DB_FILE.unlink(missing_ok=True)
os.environ["DATABASE_URL"] = f"sqlite:///{DB_FILE.as_posix()}"

from app import (ActionLog, ForensicLog, Inject, Role, Scenario,  # noqa: E402
                 ScenarioPath, User, app, bcrypt, db, socketio)


def seed():
    password = "demo-" + secrets.token_hex(6)
    with app.app_context():
        db.create_all()
        hashed = bcrypt.generate_password_hash(password).decode()
        users = {name: User(username=name, password_hash=hashed, roles=[Role(name=name)])
                 for name in ("lead", "analyst", "observer")}
        db.session.add_all(users.values())

        recovery = Scenario(name="Stage 2: Recovery",
                            description="The threat is contained. Restore systems and tell staff what happened.")
        outbreak = Scenario(name="Stage 1: Ransomware outbreak",
                            description="Files on a finance laptop are being encrypted. Contain it before it spreads.")
        db.session.add_all([recovery, outbreak])
        db.session.flush()
        outbreak.paths.append(ScenarioPath(description="Threat contained", condition="containment_logged",
                                           next_scenario_id=recovery.id))
        for seconds, kind, message in [
            (3, "alert", "Antivirus reports unusual file changes on FIN-LAPTOP-07."),
            (10, "report", "A user says their documents now end in .locked."),
            (20, "alert", "FIN-LAPTOP-07 is connecting to other computers."),
        ]:
            db.session.add(Inject(scenario_id=outbreak.id, time_offset_seconds=seconds,
                                  event_type=kind, message=message))
        db.session.add_all([
            ActionLog(user_id=users["analyst"].id, scenario_id=outbreak.id, action_type="investigation",
                      details="Checked FIN-LAPTOP-07 for new processes."),
            ActionLog(user_id=users["lead"].id, scenario_id=outbreak.id, action_type="communication",
                      details="Told the finance team to stop opening email attachments."),
            ForensicLog(scenario_id=outbreak.id, severity="high",
                        description="Unknown program started from the Downloads folder."),
        ])
        db.session.commit()
    return password


if __name__ == "__main__":
    demo_password = seed()
    port = int(os.environ.get("PORT", 5002))
    print("\n" + "=" * 52)
    print(f"  Open:       http://127.0.0.1:{port}")
    print("  Usernames:  lead, analyst, observer")
    print(f"  Password:   {demo_password}  (same for all three)")
    print("  Stop with Ctrl+C")
    print("=" * 52 + "\n", flush=True)
    socketio.run(app, port=port, allow_unsafe_werkzeug=True)
