"""Execution paths and their exports."""

from __future__ import annotations


from fastapi import HTTPException

from ..governance import (
    otel_export_for_path,
)
from ..schemas import (
    ExecutionPath,
    PathIndexItem,
    PathSummary,
)


from fastapi import APIRouter

import runtime.api as api

router = APIRouter()


@router.get("/paths", response_model=list[PathIndexItem], response_model_by_alias=True)
def list_paths() -> list[PathIndexItem]:
    return api.STORE.list_path_index_items()


@router.get("/paths/{path_key}", response_model=ExecutionPath, response_model_by_alias=True)
def get_path(path_key: str) -> ExecutionPath:
    path = api.STORE.load_path(path_key)
    if path is None:
        raise HTTPException(status_code=404, detail="path not found")
    return path


@router.get("/paths/{path_key}/summary", response_model=PathSummary, response_model_by_alias=True)
def get_path_summary(path_key: str) -> PathSummary:
    summary = api.STORE.summarize_path(path_key)
    if summary is None:
        raise HTTPException(status_code=404, detail="path not found")
    return summary


@router.get("/paths/{path_key}/otel")
def get_path_otel_export(path_key: str) -> dict:
    path = api.STORE.load_path(path_key)
    if path is None:
        raise HTTPException(status_code=404, detail="path not found")
    return otel_export_for_path(path)


