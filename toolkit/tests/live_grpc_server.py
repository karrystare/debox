"""A gRPC server for the toolkit live checks: health and reflection, optional TLS and token.

    uv run --with grpcio --with grpcio-health-checking --with grpcio-reflection \
        python live_grpc_server.py PORT [--tls CERT KEY] [--token TOKEN]
"""

from __future__ import annotations

import argparse
from concurrent import futures
from pathlib import Path

import grpc
from grpc_health.v1 import health, health_pb2, health_pb2_grpc
from grpc_reflection.v1alpha import reflection


class TokenCheck(grpc.ServerInterceptor):
    def __init__(self, token: str) -> None:
        self.expected = f"Bearer {token}"

    def intercept_service(self, continuation, details):  # noqa: ANN001, ANN201
        if dict(details.invocation_metadata).get("authorization") == self.expected:
            return continuation(details)

        def deny(request, context):  # noqa: ANN001, ANN202
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "bad token")

        return grpc.unary_unary_rpc_method_handler(deny)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("port")
    parser.add_argument("--tls", nargs=2, metavar=("CERT", "KEY"))
    parser.add_argument("--token")
    args = parser.parse_args()
    interceptors = [TokenCheck(args.token)] if args.token else []
    server = grpc.server(futures.ThreadPoolExecutor(4), interceptors=interceptors)
    checks = health.HealthServicer()
    checks.set("", health_pb2.HealthCheckResponse.SERVING)
    checks.set("demo.Down", health_pb2.HealthCheckResponse.NOT_SERVING)
    health_pb2_grpc.add_HealthServicer_to_server(checks, server)
    names = [health_pb2.DESCRIPTOR.services_by_name["Health"].full_name, reflection.SERVICE_NAME]
    reflection.enable_server_reflection(names, server)
    address = f"127.0.0.1:{args.port}"
    if args.tls:
        cert, key = (Path(p).read_bytes() for p in args.tls)
        server.add_secure_port(address, grpc.ssl_server_credentials([(key, cert)]))
    else:
        server.add_insecure_port(address)
    server.start()
    server.wait_for_termination()


if __name__ == "__main__":
    main()
