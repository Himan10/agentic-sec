"""API routes package."""
from fastapi import APIRouter

from .rules import router as rules_router
from .ingestion import router as ingestion_router
from .analytics import router as analytics_router
from .search import router as search_router
from .analysis import router as analysis_router
from .testing import router as testing_router
from .comments import router as comments_router
from .review import router as review_router
from .chat import router as chat_router
from .dashboard import router as dashboard_router

api_router = APIRouter()
api_router.include_router(rules_router, prefix="/rules", tags=["rules"])
api_router.include_router(ingestion_router, prefix="/ingestion", tags=["ingestion"])
api_router.include_router(analytics_router, prefix="/analytics", tags=["analytics"])
api_router.include_router(search_router, prefix="/search", tags=["search"])
api_router.include_router(analysis_router, prefix="/analysis", tags=["analysis"])
api_router.include_router(testing_router)
api_router.include_router(comments_router, prefix="/comments", tags=["comments"])
api_router.include_router(review_router, prefix="/review", tags=["review"])
api_router.include_router(chat_router, prefix="/chat", tags=["chat"])
api_router.include_router(dashboard_router, prefix="/dashboard", tags=["dashboard"])
