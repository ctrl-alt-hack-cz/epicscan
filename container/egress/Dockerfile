# Reference only. Requires a local image containing Tinyproxy and its service user.
ARG PROXY_BASE=local/tinyproxy-base:verified
FROM ${PROXY_BASE}
COPY tinyproxy.conf /etc/tinyproxy/tinyproxy.conf
COPY filter /etc/tinyproxy/filter
USER tinyproxy
ENTRYPOINT ["tinyproxy", "-d", "-c", "/etc/tinyproxy/tinyproxy.conf"]
