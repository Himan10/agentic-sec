"""Base parser interface."""
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

from ...models.rule import RuleModel, SourceFormat


class BaseParser(ABC):
    """Abstract base class for rule parsers."""
    
    @property
    @abstractmethod
    def source_format(self) -> SourceFormat:
        """Return the source format this parser handles."""
        pass
    
    @property
    @abstractmethod
    def supported_extensions(self) -> list[str]:
        """Return list of file extensions this parser supports."""
        pass
    
    @abstractmethod
    def parse(self, file_path: Path) -> Optional[RuleModel]:
        """
        Parse a rule file and return a normalized RuleModel.            
        Returns:
            RuleModel if parsing succeeds, None if file should be skipped
        """
        pass
    
    @abstractmethod
    def can_parse(self, file_path: Path) -> bool:
        """
        Check if this parser can handle the given file.            
        Returns:
            True if this parser can handle the file
        """
        pass
    
    def read_file(self, file_path: Path) -> str:
        """Read file content as string."""
        return file_path.read_text(encoding="utf-8")
