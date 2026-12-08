# Flatsat Phase 3 flight software in a container.
# Build:  docker build -t flatsat:v3 .
# Run:    docker run -d --name flatsat --network host --restart unless-stopped flatsat:v3 <laptop-ip>
#         (add --pass 60,30 after the IP to simulate passes)
FROM python:3.12-slim
WORKDIR /app
COPY flatsat_v3.py /app/
EXPOSE 5006/udp
ENTRYPOINT ["python", "-u", "flatsat_v3.py"]
