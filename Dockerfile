# The whole lab in one container:
#
#   Virtual FlatSat  --pty-->  [ Space IDS ]  -->  PWNSAT C3
#
# They travel together because the sensor opens the serial port exclusively,
# and a pseudo-terminal lives in the /dev/pts of the container that made it.
FROM python:3.12-slim-bookworm

# tini hands signals to the three processes; procps lets you see which run.
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini procps curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab

COPY bench/c3/requirements.txt /tmp/c3-requirements.txt
RUN pip install --no-cache-dir -r /tmp/c3-requirements.txt \
 && pip install --no-cache-dir pyserial

COPY bench/ /lab/bench/
COPY attacks/ /lab/attacks/
COPY challenges/ /lab/challenges/
COPY start.sh /lab/start.sh
RUN chmod +x /lab/start.sh /lab/bench/sim/run.sh /lab/bench/ids/run.sh

EXPOSE 5010 5011 8000

ENV PYTHONUNBUFFERED=1 \
    FLATSAT_TTY=/tmp/flatsat/tty \
    PWNSAT_C3_IDS_ENDPOINT=127.0.0.1:5010

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/lab/start.sh"]
