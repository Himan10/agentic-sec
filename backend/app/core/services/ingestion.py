"""Rule ingestion service."""
import logging
from pathlib import Path
from typing import Optional

from sqlalchemy.orm import Session

from ..parsers.factory import ParserFactory
from ...db.repository import RuleRepository
from ...models.rule import RuleModel, SourceFormat, IngestionResult

logger = logging.getLogger(__name__)


class IngestionService:
    """Service for ingesting rules from files and directories."""
    
    def __init__(self, db: Session):
        """Initialize the ingestion service."""
        self.db = db
        self.repository = RuleRepository(db)
        self.parser_factory = ParserFactory()
    
    def ingest_directory(
        self,
        directory: Path,
        recursive: bool = True,
        formats: Optional[list[SourceFormat]] = None,
    ) -> IngestionResult:
        """
        Ingest all rules from a directory.
        
        Args:
            directory: Path to directory containing rules
            recursive: Whether to scan subdirectories
            formats: Optional filter for specific formats
            
        Returns:
            IngestionResult with statistics
        """
        if not directory.exists():
            raise ValueError(f"Directory does not exist: {directory}")
        
        if not directory.is_dir():
            raise ValueError(f"Path is not a directory: {directory}")
        
        # Get all supported file extensions
        extensions = self.parser_factory.get_supported_extensions()
        
        # Find all rule files
        files: list[Path] = []
        if recursive:
            for ext in extensions:
                files.extend(directory.rglob(f"*{ext}"))
        else:
            for ext in extensions:
                files.extend(directory.glob(f"*{ext}"))
        
        # Process files
        total = len(files)
        ingested = 0
        failed = 0
        errors: list[dict] = []
        
        for file_path in files:
            try:
                result = self.ingest_file(file_path, formats)
                if result:
                    ingested += 1
                else:
                    # File was skipped (not matching format filter or already exists)
                    pass
            except Exception as e:
                failed += 1
                errors.append({
                    "file": str(file_path),
                    "error": str(e),
                })
                logger.warning(f"Failed to ingest {file_path}: {e}")
        
        # Commit all changes
        try:
            self.repository.commit()
        except Exception as e:
            self.repository.rollback()
            raise RuntimeError(f"Failed to commit ingestion: {e}")
        
        return IngestionResult(
            total_files=total,
            ingested=ingested,
            failed=failed,
            errors=errors,
        )
    
    def ingest_file(
        self,
        file_path: Path,
        formats: Optional[list[SourceFormat]] = None,
    ) -> Optional[RuleModel]:
        """
        Ingest a single rule file.
        
        Args:
            file_path: Path to the rule file
            formats: Optional filter for specific formats
            
        Returns:
            RuleModel if ingested, None if skipped
            
        Raises:
            ValueError: If parsing fails
        """
        # Get appropriate parser
        parser = self.parser_factory.get_parser(file_path)
        
        if not parser:
            logger.debug(f"No parser found for: {file_path}")
            return None
        
        if formats and parser.source_format not in formats:
            logger.debug(f"Skipping {file_path} - format {parser.source_format} not in filter")
            return None
        
        rule = parser.parse(file_path)
        
        if not rule:
            return None
        
        if self.repository.rule_exists(rule.id):
            logger.debug(f"Rule already exists: {rule.id}")
            return None
        
        # Store in database
        self.repository.create_rule(rule)
        logger.info(f"Ingested rule: {rule.id} - {rule.title}")
        
        return rule
    
    def ingest_files(
        self,
        file_paths: list[Path],
        formats: Optional[list[SourceFormat]] = None,
    ) -> IngestionResult:
        """
        Ingest multiple specific files.
        
        Args:
            file_paths: List of file paths to ingest
            formats: Optional filter for specific formats
            
        Returns:
            IngestionResult with statistics
        """
        total = len(file_paths)
        ingested = 0
        failed = 0
        errors: list[dict] = []
        
        for file_path in file_paths:
            try:
                result = self.ingest_file(file_path, formats)
                if result:
                    ingested += 1
            except Exception as e:
                failed += 1
                errors.append({
                    "file": str(file_path),
                    "error": str(e),
                })
        
        # Commit all changes
        try:
            self.repository.commit()
        except Exception as e:
            self.repository.rollback()
            raise RuntimeError(f"Failed to commit ingestion: {e}")
        
        return IngestionResult(
            total_files=total,
            ingested=ingested,
            failed=failed,
            errors=errors,
        )
    
    def ingest_from_content(
        self,
        filename: str,
        content: str,
    ) -> Optional[RuleModel]:
        """
        Ingest a rule from file content (for uploads).
        
        Args:
            filename: Original filename (used to determine format)
            content: File content as string
            
        Returns:
            RuleModel if ingested, None if skipped
        """
        # Get parser based on filename extension
        parser = self.parser_factory.get_parser_for_extension(filename)
        
        if not parser:
            logger.debug(f"No parser found for: {filename}")
            return None
        
        # Parse the content
        rule = parser.parse_content(content, filename)
        
        if not rule:
            return None
        
        # Check if rule already exists
        if self.repository.rule_exists(rule.id):
            logger.debug(f"Rule already exists: {rule.id}")
            return None
        
        # Store in database
        self.repository.create_rule(rule)
        self.repository.commit()
        logger.info(f"Ingested rule: {rule.id} - {rule.title}")
        
        return rule
