"""FastAPI application entry point."""
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .config import settings
from .db.database import init_db, SessionLocal
from .api.routes import api_router

# Configure logging
logging.basicConfig(
    level=logging.DEBUG if settings.DEBUG else logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# Default rules directory for auto-ingestion
DEFAULT_RULES_DIR = Path("/app/rules/detection-rules")  # Docker path
LOCAL_RULES_DIR = Path(__file__).resolve().parent.parent.parent / "rules" / "detection-rules"  # Local dev path


def auto_ingest_rules():
    """Auto-ingest rules on first startup if database is empty."""
    from .models.database import Rule
    from .core.services.ingestion import IngestionService
    
    db = SessionLocal()
    try:
        # Check if any rules exist
        rule_count = db.query(Rule).count()
        
        if rule_count > 0:
            logger.info(f"Database already has {rule_count} rules, skipping auto-ingestion")
            return
        
        # Determine rules directory
        rules_dir = DEFAULT_RULES_DIR if DEFAULT_RULES_DIR.exists() else LOCAL_RULES_DIR
        
        if not rules_dir.exists():
            logger.warning(f"Rules directory not found: {rules_dir}, skipping auto-ingestion")
            return
        
        logger.info(f"First startup detected. Auto-ingesting rules from {rules_dir}...")
        
        service = IngestionService(db)
        result = service.ingest_directory(rules_dir, recursive=True)
        
        logger.info(
            f"Auto-ingestion complete: {result.ingested} rules ingested, "
            f"{result.failed} failed, {result.skipped} skipped"
        )
        
        if result.errors:
            for err in result.errors[:5]:  # Log first 5 errors
                logger.warning(f"  - {err}")
    except Exception as e:
        logger.error(f"Auto-ingestion failed: {e}")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    # Startup
    logger.info("Starting Angetic.sec API...")
    init_db()
    logger.info("Database initialized")
    
    # Auto-ingest rules on first run
    auto_ingest_rules()
    
    yield
    
    # Shutdown
    logger.info("Shutting down Angetic.sec API...")


# Create FastAPI app
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Detection Rule Management Platform - Ingest, catalog, and analyze security detection rules",
    lifespan=lifespan,
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API router
app.include_router(api_router, prefix=settings.API_V1_PREFIX)


@app.get("/")
def root():
    """Root endpoint."""
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "docs": "/docs",
        "api": settings.API_V1_PREFIX,
    }


@app.get("/health")
def health_check():
    """Health check endpoint."""
    return {"status": "healthy"}
