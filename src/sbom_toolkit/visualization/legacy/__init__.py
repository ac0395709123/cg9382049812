"""
Legacy visualization modules and templates.

.. deprecated::
    This module contains deprecated visualization templates that have been
    superseded by the unified visualization system.

The following templates have been deprecated and moved here:
    - d3_force_directed_template.html
    - d3_circular_template.html
    - d3_hierarchical_template.html
    - enhanced_pyvis_template.html
    - layered_graph_template.html

Use the new unified template system instead:
    - templates/unified_template.html (supports all layout types)

Example migration:
    # Old (deprecated):
    from sbom_toolkit.visualization.legacy import SBOMGraph

    # New (recommended):
    from sbom_toolkit.visualization import create_unified_visualization
    html_path = create_unified_visualization(sbom_path, output_path)

The new unified template features:
    - Dark cybersecurity-themed UI
    - Glassmorphism sidebar with modern controls
    - Support for force-directed, hierarchical, and circular layouts
    - Real-time filtering and search
    - Keyboard shortcuts and command palette
    - GNN prediction visualization
    - Vulnerability highlighting with animations
"""

import warnings
from pathlib import Path

# Path to legacy templates
LEGACY_TEMPLATES_DIR = Path(__file__).parent / "templates"

warnings.warn(
    "sbom_toolkit.visualization.legacy is deprecated. "
    "Use sbom_toolkit.visualization.create_unified_visualization instead.",
    DeprecationWarning,
    stacklevel=2,
)
