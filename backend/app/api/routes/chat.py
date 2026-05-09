"""Generative UI chat endpoint — streaming SSE agent responses."""
import json
import logging

from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..deps import get_db
from ...config import settings
from ...core.services.agent_service import AgentService

router = APIRouter()
logger = logging.getLogger(__name__)


class ChatMessage(BaseModel):
    role: str   # "user" | "assistant"
    content: str


class ChatRequest(BaseModel):
    message: str
    history: list[ChatMessage] = []
    cloudtrail_events: list[dict] = []


@router.post("/")
async def chat(request: ChatRequest, db: Session = Depends(get_db)):
    """
    Streaming chat endpoint. Returns an SSE stream of events:

    - {"type": "thinking", "content": "Searching rules..."}
    - {"type": "text",     "content": "Found 8 rules..."}
    - {"type": "tool_call","name": "renderRuleList", "args": {...}}
    - {"type": "error",    "content": "..."}
    - {"type": "done"}
    """
    service = AgentService(
        db=db,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )

    events = await service.stream(
        request.message,
        [h.model_dump() for h in request.history],
        cloudtrail_events=request.cloudtrail_events,
    )

    async def generate():
        for event in events:
            yield f"data: {json.dumps(event)}\n\n"
        yield 'data: {"type":"done"}\n\n'

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
