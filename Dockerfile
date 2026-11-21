# syntax=docker/dockerfile:1
#
# mnd-iam-api container image (E06-T04, container part; ADR-001 D1, D4).
#
#   docker build -t mnd-iam-api .
#   docker run --rm -p 8081:8081 --env-file .env mnd-iam-api
#
# Tests do not run here: the postgres group needs Docker (Testcontainers). Run `./run.sh verify` first.
# The image holds no secrets. IAM_DB_PASSWORD, IAM_ISSUER_URI, IAM_TOKEN_DIGEST_KEY, and
# IAM_SIGNING_KEY_ENCRYPTION_KEY come from the runtime environment (names in .env.example);
# without them the service refuses to start.

ARG TEMURIN_VERSION=25.0.5.1_2

# ---- Build: compile the Spring Boot jar with the Maven wrapper on JDK 25 ----
FROM eclipse-temurin:${TEMURIN_VERSION}-jdk-noble AS build
WORKDIR /workspace

# Dependencies first, so source changes reuse this layer and the Maven cache.
COPY mvnw pom.xml ./
COPY .mvn/ .mvn/
RUN --mount=type=cache,target=/root/.m2 \
    ./mvnw -B -q dependency:go-offline

COPY src/ src/
RUN --mount=type=cache,target=/root/.m2 \
    ./mvnw -B -q -DskipTests package \
 && cp target/mnd-iam-api-*.jar /workspace/application.jar

# Split the jar into layers (dependencies change less often than the application).
RUN java -Djarmode=tools -jar /workspace/application.jar \
      extract --layers --launcher --destination /workspace/extracted

# ---- Runtime: JRE 25 only, non-root ----
FROM eclipse-temurin:${TEMURIN_VERSION}-jre-noble

LABEL org.opencontainers.image.title="mnd-iam-api" \
      org.opencontainers.image.description="Identity and access management service (OAuth2/OIDC SSO) for the mnd platform"

# The base image's unprivileged user (uid 1000).
USER ubuntu:ubuntu
WORKDIR /app

COPY --from=build --chown=ubuntu:ubuntu /workspace/extracted/dependencies/ ./
COPY --from=build --chown=ubuntu:ubuntu /workspace/extracted/spring-boot-loader/ ./
COPY --from=build --chown=ubuntu:ubuntu /workspace/extracted/snapshot-dependencies/ ./
COPY --from=build --chown=ubuntu:ubuntu /workspace/extracted/application/ ./

# prod: JSON logs at NOTICE and above, https issuer required (application-prod.properties).
# Override SPRING_PROFILES_ACTIVE for local use.
ENV SPRING_PROFILES_ACTIVE=prod \
    IAM_HTTP_PORT=8081 \
    JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"

EXPOSE 8081

# Liveness only; readiness (/health/readiness, which checks the database) is for the orchestrator.
# The JRE image has no curl or wget, so bash speaks HTTP over /dev/tcp.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/${IAM_HTTP_PORT} && printf 'GET /health/liveness HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3 && head -n 1 <&3 | grep -q ' 200 '"]

ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]
