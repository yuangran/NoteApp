FROM python:3.11-slim

WORKDIR /app

# iputils-ping so the admin "test the server" tool can actually ping a host.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

# Flaw #6 / #13 fix (least privilege): the app gets its own user and one folder
# it may write to - its log (rw-r-----, owner only). config.env and the password
# backup are not created at all: a file that does not exist cannot leak.
RUN useradd --system --no-create-home notesapp \
    && mkdir -p /var/log/notesapp \
    && touch /var/log/notesapp/app.log \
    && chown -R notesapp:notesapp /var/log/notesapp \
    && chmod 0750 /var/log/notesapp \
    && chmod 0640 /var/log/notesapp/app.log

# Everything after this line runs as notesapp, not root. The code in /app stays
# owned by root, so the app cannot change it either.
USER notesapp

EXPOSE 5000

CMD ["python", "app.py"]
