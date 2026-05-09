"""Parser factory for automatic format detection."""
from pathlib import Path
from typing import Optional

from .base import BaseParser
from .sigma import SigmaParser
from .sentinel import SentinelParser
from .elastic import ElasticParser
from ...models.rule import SourceFormat


class ParserFactory:
    """Factory for creating and selecting appropriate parsers."""
    
    def __init__(self):
        """Initialize with all available parsers."""
        self._parsers: list[BaseParser] = [
            ElasticParser(),   # check TOML first (unique extension)
            SigmaParser(),     # then check Sigma (YAML with logsource/detection)
            SentinelParser(),  # then check Sentinel (YAML with query/tactics)
        ]
    
    def get_parser(self, file_path: Path) -> Optional[BaseParser]:
        """
        Get the appropriate parser for a file.
            
        Returns:
            Appropriate parser or None if no parser can handle the file
        """
        for parser in self._parsers:
            if parser.can_parse(file_path):
                return parser
        return None
    
    def get_parser_for_format(self, source_format: SourceFormat) -> Optional[BaseParser]:
        """
        Get parser for a specific format.
            
        Returns:
            Parser for the format or None
        """
        for parser in self._parsers:
            if parser.source_format == source_format:
                return parser
        return None
    
    def get_supported_extensions(self) -> list[str]:
        """Get all supported file extensions."""
        extensions = set()
        for parser in self._parsers:
            extensions.update(parser.supported_extensions)
        return list(extensions)
