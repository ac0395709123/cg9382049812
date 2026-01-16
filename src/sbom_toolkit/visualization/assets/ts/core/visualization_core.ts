/**
 * SBOM Visualization Core Module
 * 
 * Consolidated shared functionality for all visualization types.
 * This module provides common utilities for tooltips, filtering, zoom controls,
 * node selection, and export functionality.
 */

// =============================================================================
// Type Definitions
// =============================================================================

export interface SBOMNode {
    id: string;
    label: string;
    fullLabel?: string;
    name?: string;
    type?: 'SBOM' | 'LIBRARY' | 'LICENSE' | string;
    version?: string;
    description?: string;
    layer?: number;
    size?: number;
    color?: string;
    isVulnerable?: boolean;
    isDependent?: boolean;
    isDependentOnVulnerable?: boolean;
    vulnerabilities?: Vulnerability[];
    licenses?: License[];
    gnnPrediction?: string;
    gnnConfidence?: number;
    x?: number;
    y?: number;
    fx?: number | null;
    fy?: number | null;
}

export interface SBOMLink {
    source: string | SBOMNode;
    target: string | SBOMNode;
    relationship?: 'direct' | 'transitive' | 'license' | string;
    weight?: number;
    color?: string;
    isVulnerableConnection?: boolean;
    isDependentConnection?: boolean;
}

export interface Vulnerability {
    id?: string;
    cve_id?: string;
    source_id?: string;
    description?: string;
    cvss_score?: number;
    cvss_severity?: string;
    cvss_vector?: string;
    published_date?: string;
    modified_date?: string;
    references?: VulnerabilityReference[];
    recommendation?: string;
    status?: string;
    fixed_versions?: string[];
}

export interface VulnerabilityReference {
    url: string;
    type?: string;
}

export interface License {
    id?: string;
    name: string;
    type?: 'permissive' | 'copyleft' | 'proprietary' | 'unknown' | string;
    url?: string;
}

export interface GraphData {
    nodes: SBOMNode[];
    links: SBOMLink[];
}

export interface HierarchicalData extends SBOMNode {
    children?: HierarchicalData[];
}

export interface VisualizationData {
    data: GraphData | HierarchicalData;
    layout?: string;
}

export interface TemplateData {
    statistics: {
        total_components: number;
        vulnerable_components: number;
        critical_vulnerabilities: number;
    };
    visualization_data: {
        'force-directed'?: VisualizationData;
        'hierarchical'?: VisualizationData;
        'circular'?: VisualizationData;
    };
}

export interface FilterState {
    direct: boolean;
    transitive: boolean;
    licenses: boolean;
    vulnerable: boolean;
}

export interface VisualizationOptions {
    onNodeClick?: (node: SBOMNode) => void;
    onNodeHover?: (node: SBOMNode | null, event?: MouseEvent) => void;
    filters?: FilterState;
}

// =============================================================================
// Design System Colors (matching CSS variables)
// =============================================================================

export const Colors = {
    bgPrimary: '#0a0e1a',
    bgSecondary: '#0f1629',
    bgTertiary: '#1a1f3a',
    
    accentPrimary: '#00d4ff',
    accentSecondary: '#7c3aed',
    
    safe: '#00ff88',
    vulnerable: '#ff4757',
    warning: '#ffa502',
    critical: '#ff2d55',
    
    textPrimary: '#e8eaf6',
    textSecondary: '#9fa8da',
    textMuted: '#5c6bc0',
    
    nodeSbom: '#64748b',
    nodeLibrary: '#3b82f6',
    nodeLicense: '#a855f7',
    
    linkDirect: 'rgba(0, 212, 255, 0.6)',
    linkTransitive: 'rgba(124, 58, 237, 0.5)',
    linkLicense: 'rgba(168, 85, 247, 0.4)',
} as const;

// =============================================================================
// Utility Functions
// =============================================================================

/**
 * Get the appropriate color for a node based on its state
 */
export function getNodeColor(node: SBOMNode): string {
    if (node.isVulnerable) return Colors.vulnerable;
    if (node.isDependent || node.isDependentOnVulnerable) return Colors.warning;
    if (node.type === 'LICENSE') return Colors.nodeLicense;
    if (node.type === 'SBOM') return Colors.nodeSbom;
    return node.color || Colors.nodeLibrary;
}

/**
 * Get the stroke color for a node based on GNN confidence
 */
export function getNodeStroke(node: SBOMNode): string {
    if (node.gnnConfidence !== undefined && node.type !== 'LICENSE') {
        const conf = node.gnnConfidence || 0;
        // Interpolate from green (safe) to red (vulnerable) based on confidence
        const r = Math.round(conf * 255);
        const g = Math.round((1 - conf) * 255);
        return `rgb(${r}, ${g}, 136)`;
    }
    return 'rgba(255,255,255,0.3)';
}

/**
 * Get CSS class names for a node
 */
export function getNodeClass(node: SBOMNode): string {
    const classes = ['node'];
    if (node.isVulnerable) classes.push('vulnerable');
    if (node.isDependent || node.isDependentOnVulnerable) classes.push('dependent');
    if (node.type) classes.push(node.type.toLowerCase());
    return classes.join(' ');
}

/**
 * Get the appropriate color for a link based on its state
 */
export function getLinkColor(link: SBOMLink): string {
    if (link.isVulnerableConnection) return Colors.vulnerable;
    if (link.isDependentConnection) return Colors.warning;
    if (link.relationship === 'license') return Colors.linkLicense;
    if (link.relationship === 'transitive') return Colors.linkTransitive;
    return link.color || Colors.linkDirect;
}

/**
 * Truncate a label to a maximum length
 */
export function truncateLabel(label: string, maxLength: number = 15): string {
    if (!label) return '';
    return label.length > maxLength ? label.substring(0, maxLength - 2) + '...' : label;
}

/**
 * Get severity badge class for a vulnerability
 */
export function getSeverityBadgeClass(severity: string): string {
    const normalized = (severity || 'unknown').toLowerCase();
    switch (normalized) {
        case 'critical': return 'badge-critical';
        case 'high': return 'badge-high';
        case 'medium': return 'badge-medium';
        case 'low': return 'badge-low';
        default: return 'badge-low';
    }
}

/**
 * Format a date string for display
 */
export function formatDate(dateString: string | undefined): string {
    if (!dateString) return 'Unknown';
    try {
        return new Date(dateString).toLocaleDateString();
    } catch {
        return 'Unknown';
    }
}

// =============================================================================
// Tooltip Management
// =============================================================================

export class TooltipManager {
    private element: HTMLElement;
    private hideTimeout: number | null = null;
    
    constructor(elementId: string = 'tooltip') {
        const el = document.getElementById(elementId);
        if (!el) {
            throw new Error(`Tooltip element with id "${elementId}" not found`);
        }
        this.element = el;
        this.setupTooltipInteraction();
    }
    
    private setupTooltipInteraction(): void {
        this.element.addEventListener('mouseenter', () => {
            if (this.hideTimeout) {
                clearTimeout(this.hideTimeout);
                this.hideTimeout = null;
            }
        });
        
        this.element.addEventListener('mouseleave', () => {
            this.hide();
        });
    }
    
    show(event: MouseEvent, node: SBOMNode): void {
        if (this.hideTimeout) {
            clearTimeout(this.hideTimeout);
            this.hideTimeout = null;
        }
        
        this.element.innerHTML = this.buildTooltipContent(node);
        this.positionTooltip(event);
        this.element.classList.add('visible');
        
        // Re-initialize icons if using Lucide
        if (typeof (window as any).lucide !== 'undefined') {
            (window as any).lucide.createIcons({ nodes: [this.element] });
        }
    }
    
    hide(): void {
        this.hideTimeout = window.setTimeout(() => {
            this.element.classList.remove('visible');
        }, 100);
    }
    
    private positionTooltip(event: MouseEvent): void {
        const rect = this.element.getBoundingClientRect();
        let left = event.pageX + 15;
        let top = event.pageY - 15;
        
        if (left + rect.width > window.innerWidth - 20) {
            left = window.innerWidth - rect.width - 20;
        }
        if (top + rect.height > window.innerHeight - 20) {
            top = window.innerHeight - rect.height - 20;
        }
        if (top < 20) top = 20;
        
        this.element.style.left = `${left}px`;
        this.element.style.top = `${top}px`;
    }
    
    private buildTooltipContent(node: SBOMNode): string {
        const iconColor = node.isVulnerable ? Colors.vulnerable : Colors.accentPrimary;
        const iconBg = node.isVulnerable ? 'var(--color-vulnerable-dim)' : 'var(--color-surface-card)';
        
        let html = `
            <div class="tooltip-header">
                <div class="tooltip-icon" style="background: ${iconBg}; color: ${iconColor}">
                    <i data-lucide="${node.isVulnerable ? 'alert-triangle' : 'package'}" width="18" height="18"></i>
                </div>
                <div>
                    <div class="tooltip-title">${node.fullLabel || node.label || node.name || node.id}</div>
                    <div class="tooltip-subtitle">${node.type || 'Component'}${node.version ? ' v' + node.version : ''}</div>
                </div>
            </div>
        `;
        
        if (node.description) {
            html += `<div class="tooltip-content">${node.description}</div>`;
        }
        
        // GNN Analysis Section
        if (node.gnnPrediction && node.gnnPrediction !== 'Unknown' && node.gnnPrediction !== 'Error') {
            const confPercent = ((node.gnnConfidence || 0) * 100).toFixed(1);
            const predColor = node.gnnPrediction === 'Vulnerable' ? Colors.warning : Colors.safe;
            html += `
                <div class="tooltip-section">
                    <div class="tooltip-section-title">GNN Analysis</div>
                    <div style="font-size: 12px;">
                        Prediction: <strong style="color: ${predColor}">${node.gnnPrediction}</strong><br>
                        Confidence: ${confPercent}%
                    </div>
                </div>
            `;
        }
        
        // Licenses Section
        if (node.licenses && node.licenses.length > 0) {
            html += `
                <div class="tooltip-section license">
                    <div class="tooltip-section-title">Licenses</div>
                    <div style="font-size: 12px;">
                        ${node.licenses.map(l => {
                            const color = l.type === 'permissive' ? Colors.safe : 
                                         l.type === 'copyleft' ? Colors.warning : Colors.textSecondary;
                            return `<span style="color: ${color}">${l.name}</span>`;
                        }).join(', ')}
                    </div>
                </div>
            `;
        }
        
        // Vulnerabilities Section
        if (node.isVulnerable && node.vulnerabilities && node.vulnerabilities.length > 0) {
            html += `
                <div class="tooltip-section vulnerable">
                    <div class="tooltip-section-title">Vulnerabilities (${node.vulnerabilities.length})</div>
                    <div style="font-size: 12px;">
                        ${node.vulnerabilities.slice(0, 3).map(v => 
                            `<div style="margin-bottom: 4px;"><strong style="color: ${Colors.vulnerable}">${v.id || v.cve_id}</strong></div>`
                        ).join('')}
                        ${node.vulnerabilities.length > 3 ? 
                            `<div style="color: ${Colors.textMuted}">+ ${node.vulnerabilities.length - 3} more</div>` : ''}
                    </div>
                </div>
            `;
        } else if (node.isDependent || node.isDependentOnVulnerable) {
            html += `
                <div class="tooltip-section warning">
                    <div class="tooltip-section-title">Dependency Warning</div>
                    <div style="font-size: 12px;">This component depends on vulnerable packages.</div>
                </div>
            `;
        }
        
        return html;
    }
}

// =============================================================================
// Filter Manager
// =============================================================================

export class FilterManager {
    private filters: FilterState;
    private searchTerm: string = '';
    private onFilterChange: (() => void) | null = null;
    
    constructor(initialFilters?: Partial<FilterState>) {
        this.filters = {
            direct: true,
            transitive: true,
            licenses: true,
            vulnerable: false,
            ...initialFilters
        };
    }
    
    setFilterChangeCallback(callback: () => void): void {
        this.onFilterChange = callback;
    }
    
    setFilter(name: keyof FilterState, value: boolean): void {
        this.filters[name] = value;
        this.onFilterChange?.();
    }
    
    toggleFilter(name: keyof FilterState): boolean {
        this.filters[name] = !this.filters[name];
        this.onFilterChange?.();
        return this.filters[name];
    }
    
    getFilter(name: keyof FilterState): boolean {
        return this.filters[name];
    }
    
    getAllFilters(): FilterState {
        return { ...this.filters };
    }
    
    setSearchTerm(term: string): void {
        this.searchTerm = term.toLowerCase();
        this.onFilterChange?.();
    }
    
    getSearchTerm(): string {
        return this.searchTerm;
    }
    
    shouldShowNode(node: SBOMNode): boolean {
        const label = (node.label || node.id || '').toLowerCase();
        const matchesSearch = !this.searchTerm || label.includes(this.searchTerm);
        
        if (this.filters.vulnerable) {
            return (node.isVulnerable || node.isDependent || false) && matchesSearch;
        }
        
        return matchesSearch;
    }
    
    shouldShowLink(link: SBOMLink): boolean {
        const rel = link.relationship;
        if (rel === 'direct' && !this.filters.direct) return false;
        if (rel === 'transitive' && !this.filters.transitive) return false;
        if (rel === 'license' && !this.filters.licenses) return false;
        return true;
    }
    
    getNodeOpacity(node: SBOMNode): number {
        return this.shouldShowNode(node) ? 1 : 0.15;
    }
}

// =============================================================================
// Statistics Calculator
// =============================================================================

export class StatisticsCalculator {
    static calculate(data: TemplateData): {
        totalComponents: number;
        vulnerableComponents: number;
        criticalVulnerabilities: number;
        uniqueLicenses: number;
        licensesByType: Map<string, Set<string>>;
    } {
        const stats = data.statistics || {
            total_components: 0,
            vulnerable_components: 0,
            critical_vulnerabilities: 0
        };
        
        const licenses = new Set<string>();
        const licensesByType = new Map<string, Set<string>>();
        
        Object.values(data.visualization_data || {}).forEach(layoutData => {
            if (layoutData?.data && 'nodes' in layoutData.data) {
                (layoutData.data as GraphData).nodes.forEach(node => {
                    if (node.licenses) {
                        node.licenses.forEach(license => {
                            licenses.add(license.name);
                            const type = license.type || 'unknown';
                            if (!licensesByType.has(type)) {
                                licensesByType.set(type, new Set());
                            }
                            licensesByType.get(type)!.add(license.name);
                        });
                    }
                });
            }
        });
        
        return {
            totalComponents: stats.total_components,
            vulnerableComponents: stats.vulnerable_components,
            criticalVulnerabilities: stats.critical_vulnerabilities,
            uniqueLicenses: licenses.size,
            licensesByType
        };
    }
}

// =============================================================================
// Export Manager
// =============================================================================

export class ExportManager {
    static exportSVG(svgElement: SVGSVGElement, filename: string = 'sbom-visualization.svg'): void {
        const serializer = new XMLSerializer();
        let svgString = serializer.serializeToString(svgElement);
        
        // Add inline styles for exported SVG
        const styles = `
            <style>
                .node text { 
                    font-family: 'JetBrains Mono', monospace; 
                    font-size: 11px; 
                    fill: #e8eaf6; 
                }
                .link { stroke-opacity: 0.6; }
                .node.vulnerable circle { fill: #ff4757; }
                .node.dependent circle { fill: #ffa502; }
            </style>
        `;
        svgString = svgString.replace('>', '>' + styles);
        
        const blob = new Blob([svgString], { type: 'image/svg+xml' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = filename;
        link.click();
        URL.revokeObjectURL(url);
    }
    
    static async exportPNG(svgElement: SVGSVGElement, filename: string = 'sbom-visualization.png'): Promise<void> {
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        if (!ctx) throw new Error('Could not get canvas context');
        
        const svgData = new XMLSerializer().serializeToString(svgElement);
        const img = new Image();
        
        return new Promise((resolve, reject) => {
            img.onload = () => {
                canvas.width = img.width;
                canvas.height = img.height;
                
                // Fill background
                ctx.fillStyle = Colors.bgPrimary;
                ctx.fillRect(0, 0, canvas.width, canvas.height);
                
                ctx.drawImage(img, 0, 0);
                
                canvas.toBlob((blob) => {
                    if (!blob) {
                        reject(new Error('Could not create blob'));
                        return;
                    }
                    const url = URL.createObjectURL(blob);
                    const link = document.createElement('a');
                    link.href = url;
                    link.download = filename;
                    link.click();
                    URL.revokeObjectURL(url);
                    resolve();
                }, 'image/png');
            };
            
            img.onerror = reject;
            img.src = 'data:image/svg+xml;base64,' + btoa(unescape(encodeURIComponent(svgData)));
        });
    }
}

// =============================================================================
// Keyboard Shortcut Manager
// =============================================================================

export interface ShortcutConfig {
    key: string;
    ctrlKey?: boolean;
    metaKey?: boolean;
    shiftKey?: boolean;
    action: () => void;
    description: string;
}

export class KeyboardShortcutManager {
    private shortcuts: ShortcutConfig[] = [];
    private enabled: boolean = true;
    
    constructor() {
        document.addEventListener('keydown', this.handleKeyDown.bind(this));
    }
    
    register(config: ShortcutConfig): void {
        this.shortcuts.push(config);
    }
    
    registerMany(configs: ShortcutConfig[]): void {
        configs.forEach(config => this.register(config));
    }
    
    unregister(key: string): void {
        this.shortcuts = this.shortcuts.filter(s => s.key !== key);
    }
    
    enable(): void {
        this.enabled = true;
    }
    
    disable(): void {
        this.enabled = false;
    }
    
    getShortcuts(): ShortcutConfig[] {
        return [...this.shortcuts];
    }
    
    private handleKeyDown(event: KeyboardEvent): void {
        if (!this.enabled) return;
        
        // Skip if user is typing in an input
        const target = event.target as HTMLElement;
        if (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA') return;
        
        for (const shortcut of this.shortcuts) {
            const keyMatch = event.key.toLowerCase() === shortcut.key.toLowerCase();
            const ctrlMatch = !shortcut.ctrlKey || event.ctrlKey;
            const metaMatch = !shortcut.metaKey || event.metaKey;
            const shiftMatch = !shortcut.shiftKey || event.shiftKey;
            
            if (keyMatch && ctrlMatch && metaMatch && shiftMatch) {
                event.preventDefault();
                shortcut.action();
                return;
            }
        }
    }
}

// =============================================================================
// Command Palette Manager
// =============================================================================

export interface Command {
    id: string;
    title: string;
    hint?: string;
    shortcut?: string;
    icon?: string;
    action: () => void;
}

export class CommandPaletteManager {
    private overlay: HTMLElement;
    private input: HTMLInputElement;
    private results: HTMLElement;
    private commands: Command[] = [];
    private selectedIndex: number = 0;
    
    constructor(overlayId: string = 'command-palette-overlay') {
        const overlay = document.getElementById(overlayId);
        if (!overlay) throw new Error(`Command palette overlay "${overlayId}" not found`);
        
        this.overlay = overlay;
        this.input = overlay.querySelector('.command-input') as HTMLInputElement;
        this.results = overlay.querySelector('.command-results') as HTMLElement;
        
        this.setupEventListeners();
    }
    
    registerCommand(command: Command): void {
        this.commands.push(command);
    }
    
    registerCommands(commands: Command[]): void {
        commands.forEach(cmd => this.registerCommand(cmd));
    }
    
    show(): void {
        this.overlay.classList.add('visible');
        this.input.focus();
        this.input.value = '';
        this.renderResults();
    }
    
    hide(): void {
        this.overlay.classList.remove('visible');
        this.input.value = '';
        this.selectedIndex = 0;
    }
    
    toggle(): void {
        if (this.overlay.classList.contains('visible')) {
            this.hide();
        } else {
            this.show();
        }
    }
    
    private setupEventListeners(): void {
        this.overlay.addEventListener('click', (e) => {
            if (e.target === this.overlay) this.hide();
        });
        
        this.input.addEventListener('input', () => this.renderResults());
        
        this.input.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                this.selectNext();
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                this.selectPrevious();
            } else if (e.key === 'Enter') {
                e.preventDefault();
                this.executeSelected();
            } else if (e.key === 'Escape') {
                this.hide();
            }
        });
    }
    
    private renderResults(): void {
        const query = this.input.value.toLowerCase();
        const filtered = this.commands.filter(cmd => 
            cmd.title.toLowerCase().includes(query) ||
            (cmd.hint && cmd.hint.toLowerCase().includes(query))
        );
        
        this.results.innerHTML = filtered.map((cmd, i) => `
            <div class="command-item ${i === this.selectedIndex ? 'selected' : ''}" data-command="${cmd.id}">
                <div class="command-item-icon">
                    <i data-lucide="${cmd.icon || 'terminal'}" width="16" height="16"></i>
                </div>
                <div class="command-item-content">
                    <div class="command-item-title">${cmd.title}</div>
                    ${cmd.hint ? `<div class="command-item-hint">${cmd.hint}</div>` : ''}
                </div>
                ${cmd.shortcut ? `<span class="command-item-shortcut">${cmd.shortcut}</span>` : ''}
            </div>
        `).join('');
        
        // Re-initialize icons
        if (typeof (window as any).lucide !== 'undefined') {
            (window as any).lucide.createIcons({ nodes: [this.results] });
        }
        
        // Add click handlers
        this.results.querySelectorAll('.command-item').forEach(item => {
            item.addEventListener('click', () => {
                const cmdId = item.getAttribute('data-command');
                const cmd = this.commands.find(c => c.id === cmdId);
                if (cmd) {
                    cmd.action();
                    this.hide();
                }
            });
        });
    }
    
    private selectNext(): void {
        const items = this.results.querySelectorAll('.command-item');
        if (items.length === 0) return;
        
        this.selectedIndex = (this.selectedIndex + 1) % items.length;
        this.updateSelection();
    }
    
    private selectPrevious(): void {
        const items = this.results.querySelectorAll('.command-item');
        if (items.length === 0) return;
        
        this.selectedIndex = (this.selectedIndex - 1 + items.length) % items.length;
        this.updateSelection();
    }
    
    private updateSelection(): void {
        const items = this.results.querySelectorAll('.command-item');
        items.forEach((item, i) => {
            item.classList.toggle('selected', i === this.selectedIndex);
        });
    }
    
    private executeSelected(): void {
        const items = this.results.querySelectorAll('.command-item');
        const selectedItem = items[this.selectedIndex];
        if (selectedItem) {
            const cmdId = selectedItem.getAttribute('data-command');
            const cmd = this.commands.find(c => c.id === cmdId);
            if (cmd) {
                cmd.action();
                this.hide();
            }
        }
    }
}

// =============================================================================
// Default Export
// =============================================================================

export default {
    Colors,
    getNodeColor,
    getNodeStroke,
    getNodeClass,
    getLinkColor,
    truncateLabel,
    getSeverityBadgeClass,
    formatDate,
    TooltipManager,
    FilterManager,
    StatisticsCalculator,
    ExportManager,
    KeyboardShortcutManager,
    CommandPaletteManager
};


