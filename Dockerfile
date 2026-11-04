# IronPeak Fitness - Dockerfile (AUDIT VERSION - Contains intentional security gaps for Day 2 exercise)
# This is the "audit pack" Dockerfile that students must analyze for security gaps

# GAP 1: Using 'latest' tag - no version pinning (CICD-SEC-3: Dependency Chain Abuse)
FROM python:latest

# GAP 2: Running as root user (CICD-SEC-4: Poisoned Pipeline Execution / CICD-SEC-6: Insufficient Access Control)
# No USER directive - container runs as root

# GAP 3: No explicit working directory - relies on default (CICD-SEC-3)
WORKDIR /app

# GAP 4: Copying all files including potential secrets (CICD-SEC-2: Insecure Pipeline Configuration)
COPY . .

# GAP 5: Installing dependencies without --no-cache-dir and as root (CICD-SEC-3, CICD-SEC-7: Unsecured Credentials)
RUN pip install --upgrade pip && \
    pip install -r requirements.txt

# GAP 6: Exposing port without documentation (CICD-SEC-3)
EXPOSE 5050

# GAP 7: No health check defined (CICD-SEC-8: Insufficient Logging and Monitoring)
# GAP 8: Using debug mode in production (CICD-SEC-4: Poisoned Pipeline Execution)
CMD ["python", "app.py"]

# GAP 9: No multi-stage build - bloated image with build tools (CICD-SEC-3)
# GAP 10: No security scanning step (CICD-SEC-10: Insecure Pipeline Configuration)