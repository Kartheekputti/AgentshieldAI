"""Application entrypoint for running AgentShield AI."""

import uvicorn

from backend.config import get_settings


if __name__ == "__main__":
    settings = get_settings()
    uvicorn.run(
        "backend.app:app",
        host=settings.host,
        port=settings.port,
        reload=False,
    )
