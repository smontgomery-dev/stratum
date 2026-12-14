FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 -m stratum && mkdir /state && chown stratum /state
COPY api.py db.py poll.py drivers.py wireless.py tenancy.py *.sql index.html style.css app.js stratum.png fabric.svg ./
COPY vendor/ ./vendor/
COPY connection_checks.py network.js enroll.js switch.js routing.py gateway.py ./
COPY visuals.js ap.js vpc.js vpc.py vpc_worker.py inter.woff2 INTER-LICENSE.txt ./
ENV STATE=/state
USER 10001
CMD ["python","-m","uvicorn","api:app","--host","0.0.0.0","--port","8000"]
