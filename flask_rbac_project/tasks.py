"""Background jobs. Needs Redis and the Node service in pdf-service/."""
import os
from pathlib import Path

from celery import Celery

from app import Scenario, app, create_pdf, db

celery_app = Celery(
    'tasks',
    broker=os.getenv('CELERY_BROKER_URL', 'redis://localhost:6379/0'),
    backend=os.getenv('CELERY_RESULT_BACKEND', 'redis://localhost:6379/0'),
)

REPORT_DIR = Path(app.instance_path) / "reports"


@celery_app.task
def generate_pdf_async(scenario_id):
    """Create a scenario's PDF report and save it in instance/reports/."""
    with app.app_context():
        scenario = db.session.get(Scenario, scenario_id)
        if scenario is None:
            raise ValueError(f"No scenario with id {scenario_id}")
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        path = REPORT_DIR / f"scenario_{scenario_id}.pdf"
        path.write_bytes(create_pdf(scenario))
        return str(path)
