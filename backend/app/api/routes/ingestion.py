"""Ingestion API routes."""
import tempfile
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..deps import get_db
from ...core.services.ingestion import IngestionService
from ...models.rule import SourceFormat, IngestionResult

router = APIRouter()


class IngestDirectoryRequest(BaseModel):
    """Request model for directory ingestion."""
    directory: str = Field(..., description="Path to directory containing rules")
    recursive: bool = Field(True, description="Scan subdirectories")
    formats: Optional[list[str]] = Field(None, description="Filter by formats (sigma, sentinel, elastic)")


@router.post("", response_model=IngestionResult)
def ingest_rules(
    request: IngestDirectoryRequest,
    db: Session = Depends(get_db),
):
    """
    Ingest rules from a directory.
    
    Scans the specified directory for rule files and ingests them into the database.
    Supports Sigma (.yml), Sentinel KQL (.yaml), and Elastic Security (.toml) formats.
    """
    directory = Path(request.directory)
    
    if not directory.exists():
        raise HTTPException(status_code=400, detail=f"Directory does not exist: {request.directory}")
    
    if not directory.is_dir():
        raise HTTPException(status_code=400, detail=f"Path is not a directory: {request.directory}")
    
    # Parse format filter
    formats = None
    if request.formats:
        try:
            formats = [SourceFormat(f.lower()) for f in request.formats]
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid format: {e}")
    
    # Run ingestion
    service = IngestionService(db)
    
    try:
        result = service.ingest_directory(
            directory=directory,
            recursive=request.recursive,
            formats=formats,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ingestion failed: {e}")
    
    return result


class IngestFilesRequest(BaseModel):
    """Request model for file ingestion."""
    files: list[str] = Field(..., description="List of file paths to ingest")


@router.post("/files", response_model=IngestionResult)
def ingest_files(
    request: IngestFilesRequest,
    db: Session = Depends(get_db),
):
    """Ingest specific rule files."""
    file_paths = []
    
    for file_str in request.files:
        file_path = Path(file_str)
        if not file_path.exists():
            raise HTTPException(status_code=400, detail=f"File does not exist: {file_str}")
        file_paths.append(file_path)
    
    service = IngestionService(db)
    
    try:
        result = service.ingest_files(file_paths)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ingestion failed: {e}")
    
    return result


@router.post("/upload", response_model=IngestionResult)
async def upload_rules(
    files: list[UploadFile] = File(...),
    db: Session = Depends(get_db),
):
    """
    Upload and ingest rule files.
    
    Accepts multiple rule files via file upload.
    Supports .yml, .yaml (Sigma/Sentinel) and .toml (Elastic) formats.
    """
    service = IngestionService(db)
    
    total = len(files)
    ingested = 0
    failed = 0
    skipped = 0
    errors: list[dict] = []
    
    # Create temp directory for uploaded files
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)
        
        for upload_file in files:
            filename = upload_file.filename or "unknown"
            
            # Check extension
            ext = Path(filename).suffix.lower()
            if ext not in [".yml", ".yaml", ".toml"]:
                skipped += 1
                errors.append({
                    "file": filename,
                    "error": f"Unsupported file extension: {ext}",
                })
                continue
            
            try:
                # Save to temp file
                temp_file = temp_path / filename
                content = await upload_file.read()
                temp_file.write_bytes(content)
                
                # Ingest the file
                result = service.ingest_file(temp_file)
                if result:
                    ingested += 1
                else:
                    skipped += 1
                    
            except Exception as e:
                failed += 1
                errors.append({
                    "file": filename,
                    "error": str(e),
                })
    
    # Commit changes
    try:
        service.repository.commit()
    except Exception as e:
        service.repository.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to commit: {e}")
    
    return IngestionResult(
        total_files=total,
        ingested=ingested,
        failed=failed,
        skipped=skipped,
        errors=errors,
    )
