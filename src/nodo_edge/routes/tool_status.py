"""Maturity and availability of the tool catalogue for the current account."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from ..security import Principal
from ..tool_status import tool_status


def build_router(service: Any, require_principal: Any) -> APIRouter:
    router = APIRouter(tags=["tools"])

    @router.get("/api/tools/status")
    def tools_status(principal: Principal = Depends(require_principal)) -> dict[str, Any]:
        if "tools:discover" not in principal.scopes:
            raise HTTPException(status_code=403, detail="Missing permission scope: tools:discover.")
        return tool_status(service, principal)

    return router
