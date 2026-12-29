import logging
import asyncio
import datetime

import aiosmtplib
from airflow.sdk import conf, task

from includes.utils import get_smtp_conf, get_smtp_message


logger = logging.getLogger(__name__)


async def send_email(smtp_conf, email):
    logger.info("Sending test email to %s", email)

    message = await get_smtp_message(
        email_to=email,
        subject="SMTP Configuration Test for OpenCVE Scheduler",
        template="email_test",
        context={
            "web_url": conf.get("opencve", "web_base_url"),
            "year": datetime.datetime.now().year,
        },
    )

    await aiosmtplib.send(message, **smtp_conf)


@task
def run(**context):
    email_to = context["params"]["email"]
    smtp_conf = get_smtp_conf()

    logger.info("Sending an email to %s", email_to)
    # The settings dictionary may contain relay credentials. Keep it out of task logs.

    asyncio.run(send_email(smtp_conf, email_to))

    logger.info("Email sent")
