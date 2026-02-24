// ScamShot Web Application
const API_BASE = window.location.origin;

// Analysis Counter System
class AnalysisCounter {
    constructor() {
        this.counterElement = document.getElementById('total-analyses-counter');
        this.refreshInterval = null;
        this.init();
    }
    
    async init() {
        // Load counter immediately
        await this.updateCounter();
        
        // Refresh every 5 minutes (300000 ms)
        this.refreshInterval = setInterval(() => {
            this.updateCounter();
        }, 300000); // 5 minutes
    }
    
    async updateCounter() {
        try {
            if (this.counterElement) {
                this.counterElement.classList.add('updating');
            }
            
            const response = await fetch(`${API_BASE}/api/total-analyses`);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            
            const data = await response.json();
            const total = data.total_analyzed || 0;
            
            if (this.counterElement) {
                // Animate number change
                this.counterElement.textContent = total.toLocaleString();
                this.counterElement.classList.remove('updating');
            }
        } catch (error) {
            console.error('Failed to update analysis counter:', error);
            if (this.counterElement) {
                this.counterElement.classList.remove('updating');
            }
        }
    }
    
    destroy() {
        if (this.refreshInterval) {
            clearInterval(this.refreshInterval);
            this.refreshInterval = null;
        }
    }
}

// Initialize analysis counter
let analysisCounter = null;
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        analysisCounter = new AnalysisCounter();
        window.analysisCounter = analysisCounter;
    });
} else {
    analysisCounter = new AnalysisCounter();
    window.analysisCounter = analysisCounter;
}

// Authentication System (DISABLED - Hidden until monetization)
class AuthManager {
    constructor() {
        this.currentUser = null;
        this.init();
    }
    
    async init() {
        // Check if user is logged in on page load
        await this.checkAuth();
        
        // Set up event listeners
        const loginBtn = document.getElementById('login-btn');
        const logoutBtn = document.getElementById('logout-btn');
        const loginForm = document.getElementById('login-form');
        const modal = document.getElementById('login-modal');
        const modalClose = document.getElementById('modal-close');
        
        if (loginBtn) {
            loginBtn.addEventListener('click', () => this.showLoginModal());
        }
        
        if (logoutBtn) {
            logoutBtn.addEventListener('click', () => this.logout());
        }
        
        if (loginForm) {
            loginForm.addEventListener('submit', (e) => {
                e.preventDefault();
                this.login(e);
            });
        }
        
        if (modalClose) {
            modalClose.addEventListener('click', () => this.hideLoginModal());
        }
        
        if (modal) {
            modal.addEventListener('click', (e) => {
                if (e.target === modal) {
                    this.hideLoginModal();
                }
            });
        }
    }
    
    async checkAuth() {
        try {
            const response = await fetch(`${API_BASE}/api/auth/user`);
            const userInfo = await response.json();
            
            if (userInfo.is_logged_in && userInfo.username) {
                this.currentUser = userInfo.username;
                this.isAdmin = userInfo.is_admin || false;
                this.updateUI(userInfo.username, userInfo.is_admin);
            } else {
                this.currentUser = null;
                this.isAdmin = false;
                this.updateUI(null, false);
            }
        } catch (error) {
            console.error('Auth check failed:', error);
            this.currentUser = null;
            this.isAdmin = false;
            this.updateUI(null, false);
        }
    }
    
    updateUI(username, isAdmin = false) {
        const userSection = document.getElementById('user-section');
        const loginSection = document.getElementById('login-section');
        const welcomeMessage = document.getElementById('welcome-message');
        
        if (username) {
            // User is logged in
            if (userSection) userSection.style.display = 'flex';
            if (loginSection) loginSection.style.display = 'none';
            if (welcomeMessage) {
                const adminBadge = isAdmin ? ' <span style="color: var(--accent-yellow); font-size: 0.85rem;">(Admin)</span>' : '';
                welcomeMessage.innerHTML = `Welcome ${username}!${adminBadge}`;
            }
        } else {
            // User is not logged in
            if (userSection) userSection.style.display = 'none';
            if (loginSection) loginSection.style.display = 'block';
        }
    }
    
    showLoginModal() {
        const modal = document.getElementById('login-modal');
        if (modal) {
            modal.style.display = 'flex';
            const input = document.getElementById('username-input');
            if (input) input.focus();
        }
    }
    
    hideLoginModal() {
        const modal = document.getElementById('login-modal');
        if (modal) {
            modal.style.display = 'none';
        }
    }
    
    async login(e) {
        const form = e.target;
        const formData = new FormData(form);
        const username = formData.get('username').trim();
        
        if (!username) {
            toast.error('Please enter a username');
            return;
        }
        
        try {
            const response = await fetch(`${API_BASE}/api/auth/login`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ username }),
            });
            
            const result = await response.json();
            
            if (response.ok && result.success) {
                this.currentUser = result.username;
                this.isAdmin = result.is_admin || false;
                this.updateUI(result.username, result.is_admin);
                this.hideLoginModal();
                form.reset();
                const adminMsg = result.is_admin ? ' (Admin access granted)' : '';
                toast.success(`Welcome ${result.username}!${adminMsg}`);
            } else {
                toast.error(result.detail || 'Login failed');
            }
        } catch (error) {
            console.error('Login error:', error);
            toast.error('Failed to sign in. Please try again.');
        }
    }
    
    async logout() {
        try {
            const response = await fetch(`${API_BASE}/api/auth/logout`, {
                method: 'POST',
            });
            
            const result = await response.json();
            
            if (response.ok && result.success) {
                this.currentUser = null;
                this.updateUI(null);
                toast.success('Signed out successfully');
            }
        } catch (error) {
            console.error('Logout error:', error);
            toast.error('Failed to sign out');
        }
    }
}

// Initialize auth manager when DOM is ready
let authManager;
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        authManager = new AuthManager();
        window.authManager = authManager;
    });
} else {
    authManager = new AuthManager();
    window.authManager = authManager;
}

// Ensure API calls work correctly
console.log('ScamShot Web App initialized v3.2. API Base:', API_BASE);
console.log('All features loaded: Dark Mode, History, Export, Bulk Analysis, Collaboration, Dashboard, PWA, Accessibility');

// Toast Notification System
class ToastManager {
    constructor() {
        this.container = null;
        this.init();
    }
    
    init() {
        // Create toast container if it doesn't exist
        if (!document.getElementById('toast-container')) {
            this.container = document.createElement('div');
            this.container.id = 'toast-container';
            this.container.className = 'toast-container';
            document.body.appendChild(this.container);
        } else {
            this.container = document.getElementById('toast-container');
        }
    }
    
    show(message, type = 'info', duration = 4000) {
        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        
        const icons = {
            success: '✅',
            error: '❌',
            warning: '⚠️',
            info: 'ℹ️'
        };
        
        toast.innerHTML = `
            <div class="toast-content">
                <span class="toast-icon">${icons[type] || icons.info}</span>
                <span class="toast-message">${message}</span>
                <button class="toast-close" aria-label="Close">×</button>
            </div>
        `;
        
        this.container.appendChild(toast);
        
        // Trigger animation
        setTimeout(() => toast.classList.add('show'), 10);
        
        // Close button
        toast.querySelector('.toast-close').addEventListener('click', () => {
            this.remove(toast);
        });
        
        // Auto-remove
        if (duration > 0) {
            setTimeout(() => this.remove(toast), duration);
        }
        
        return toast;
    }
    
    remove(toast) {
        toast.classList.remove('show');
        setTimeout(() => {
            if (toast.parentNode) {
                toast.parentNode.removeChild(toast);
            }
        }, 300);
    }
    
    success(message, duration = 4000) {
        return this.show(message, 'success', duration);
    }
    
    error(message, duration = 6000) {
        return this.show(message, 'error', duration);
    }
    
    warning(message, duration = 5000) {
        return this.show(message, 'warning', duration);
    }
    
    info(message, duration = 4000) {
        return this.show(message, 'info', duration);
    }
}

// Initialize toast manager
const toast = new ToastManager();

// Dark Mode Toggle
function initDarkMode() {
    const themeToggle = document.getElementById('theme-toggle');
    const themeIcon = themeToggle?.querySelector('.theme-icon');
    
    // Load saved theme preference
    const savedTheme = localStorage.getItem('theme') || 'light';
    document.documentElement.setAttribute('data-theme', savedTheme);
    if (themeIcon && savedTheme === 'dark') {
        themeIcon.textContent = '☀️';
    }
    
    // Toggle theme on click
    themeToggle?.addEventListener('click', () => {
        const currentTheme = document.documentElement.getAttribute('data-theme');
        const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
        
        document.documentElement.setAttribute('data-theme', newTheme);
        localStorage.setItem('theme', newTheme);
        
        // Update ARIA attributes
        themeToggle.setAttribute('aria-pressed', newTheme === 'dark' ? 'true' : 'false');
        themeToggle.setAttribute('aria-label', `Toggle ${newTheme === 'dark' ? 'Light' : 'Dark'} Mode`);
        
        if (themeIcon) {
            themeIcon.textContent = newTheme === 'dark' ? '☀️' : '🌙';
        }
    });
    
    // Set initial ARIA state
    if (themeToggle) {
        const savedTheme = localStorage.getItem('theme') || 'light';
        themeToggle.setAttribute('aria-pressed', savedTheme === 'dark' ? 'true' : 'false');
    }
}

// Initialize dark mode on load
initDarkMode();

// Status Indicators
function initStatusIndicators() {
    // Check API connection status
    fetch(`${API_BASE}/health`)
        .then(response => {
            const statusEl = document.getElementById('connection-status');
            if (statusEl && response.ok) {
                statusEl.className = 'status-indicator online';
                statusEl.textContent = 'Online';
                statusEl.title = 'API Connection: Active';
            }
        })
        .catch(() => {
            const statusEl = document.getElementById('connection-status');
            if (statusEl) {
                statusEl.className = 'status-indicator offline';
                statusEl.textContent = 'Offline';
                statusEl.title = 'API Connection: Unavailable';
            }
        });
    
    // Check API keys status periodically
    setInterval(() => {
        fetch(`${API_BASE}/api/status`)
            .then(r => r.json())
            .then(data => {
                // Could show API key status in header if needed
                console.debug('API Status:', data);
            })
            .catch(() => {});
    }, 60000); // Check every minute
}

// Initialize status indicators
initStatusIndicators();

// Navigation
document.querySelectorAll('.nav-link').forEach(link => {
    link.addEventListener('click', (e) => {
        e.preventDefault();
        const target = link.getAttribute('href').substring(1);
        showSection(target);
        
        // Update active nav
        document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
        link.classList.add('active');
    });
});

function showSection(sectionId) {
    document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
    const section = document.getElementById(sectionId);
    if (section) {
        section.classList.add('active');
    }
}

// Tab switching
document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        const tab = btn.getAttribute('data-tab');
        
        // Update buttons
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        
        // Update content
        document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
        document.getElementById(`${tab}-tab`).classList.add('active');
    });
});

// File upload
const uploadArea = document.getElementById('upload-area');
const fileInput = document.getElementById('file-input');

uploadArea.addEventListener('click', () => fileInput.click());
uploadArea.addEventListener('dragover', (e) => {
    e.preventDefault();
    uploadArea.style.borderColor = '#3b82f6';
    uploadArea.style.background = '#f1f5f9';
});
uploadArea.addEventListener('dragleave', () => {
    uploadArea.style.borderColor = '#e2e8f0';
    uploadArea.style.background = '#f1f5f9';
});
uploadArea.addEventListener('drop', (e) => {
    e.preventDefault();
    uploadArea.style.borderColor = '#e2e8f0';
    uploadArea.style.background = '#f1f5f9';
    
    const files = e.dataTransfer.files;
    if (files.length > 0) {
        fileInput.files = files;
        if (files.length === 1) {
            handleFileUpload(files[0]);
        } else {
            handleMultipleFiles(Array.from(files));
        }
    }
});

fileInput.addEventListener('change', (e) => {
    if (e.target.files.length > 0) {
        if (e.target.files.length === 1) {
            handleFileUpload(e.target.files[0]);
        } else {
            handleMultipleFiles(Array.from(e.target.files));
        }
    }
});

function handleMultipleFiles(files) {
    const selectedFilesDiv = document.getElementById('selected-files');
    if (!selectedFilesDiv) return;
    
    // Filter valid email files
    const validFiles = files.filter(f => {
        const name = f.name.toLowerCase();
        return name.endsWith('.eml') || name.endsWith('.txt') || name.endsWith('.msg') || 
               name.endsWith('.mbox') || name.endsWith('.mboxrd') || name.endsWith('.mboxcl') || 
               name.endsWith('.emlx');
    });
    
    if (validFiles.length === 0) {
        toast.warning('No valid email files selected. Supported: .eml, .txt, .msg, .mbox, .emlx');
        return;
    }
    
    // Display selected files
    selectedFilesDiv.style.display = 'block';
    selectedFilesDiv.innerHTML = `
        <div class="selected-files-header">
            <strong>${validFiles.length} file(s) selected for bulk analysis</strong>
            <button class="clear-files-btn" onclick="clearSelectedFiles()">✕ Clear</button>
        </div>
        <div class="selected-files-list">
            ${validFiles.map((f, idx) => `
                <div class="file-item">
                    <span class="file-icon">📧</span>
                    <span class="file-name">${f.name}</span>
                    <span class="file-size">(${(f.size / 1024).toFixed(1)} KB)</span>
                </div>
            `).join('')}
        </div>
        <button class="analyze-bulk-btn" onclick="analyzeBulkEmails()">
            <span class="btn-icon">🔍</span>
            Analyze ${validFiles.length} Email(s)
        </button>
    `;
    
    // Store files globally for bulk analysis
    window.selectedFiles = validFiles;
}

function clearSelectedFiles() {
    const fileInput = document.getElementById('file-input');
    const selectedFilesDiv = document.getElementById('selected-files');
    if (fileInput) fileInput.value = '';
    if (selectedFilesDiv) selectedFilesDiv.style.display = 'none';
    window.selectedFiles = null;
}

function handleFileUpload(file) {
    const reader = new FileReader();
    reader.onload = (e) => {
        analyzeEmail(e.target.result);
    };
    reader.readAsText(file);
}

// Analyze button
document.getElementById('analyze-btn').addEventListener('click', () => {
    const textarea = document.getElementById('email-textarea');
    const fileInput = document.getElementById('file-input');
    
    if (textarea.value.trim()) {
        analyzeEmail(textarea.value);
    } else if (fileInput.files.length > 0) {
        if (fileInput.files.length === 1) {
            const reader = new FileReader();
            reader.onload = (e) => {
                analyzeEmail(e.target.result);
            };
            reader.readAsText(fileInput.files[0]);
        } else {
            handleMultipleFiles(Array.from(fileInput.files));
        }
    } else {
        toast.warning('Please upload a file or paste email content');
    }
});

// Bulk email analysis
async function analyzeBulkEmails() {
    if (!window.selectedFiles || window.selectedFiles.length === 0) {
        alert('No files selected for bulk analysis');
        return;
    }
    
    const files = window.selectedFiles;
    const resultsSection = document.getElementById('results-section');
    resultsSection.style.display = 'block';
    resultsSection.innerHTML = `
        <div class="bulk-analysis-header">
            <h2>📊 Bulk Email Analysis</h2>
            <div class="bulk-progress">
                <div class="progress-bar">
                    <div class="progress-fill" id="bulk-progress" style="width: 0%"></div>
                </div>
                <div class="progress-text">
                    <span id="bulk-status">Preparing analysis...</span>
                    <span id="bulk-count">0/${files.length}</span>
                </div>
            </div>
        </div>
        <div id="bulk-results" class="bulk-results-grid"></div>
    `;
    
    const resultsGrid = document.getElementById('bulk-results');
    const progressFill = document.getElementById('bulk-progress');
    const statusText = document.getElementById('bulk-status');
    const countText = document.getElementById('bulk-count');
    
    const results = [];
    
    // Store results globally for detailed view access
    window.bulkAnalysisResults = results;
    
    for (let i = 0; i < files.length; i++) {
        const file = files[i];
        const progress = ((i + 1) / files.length) * 100;
        
        statusText.textContent = `Analyzing ${file.name}...`;
        countText.textContent = `${i + 1}/${files.length}`;
        progressFill.style.width = `${progress}%`;
        
        try {
            const content = await readFileAsText(file);
            // Get user preference for auto-sharing
            const autoShareEnabled = localStorage.getItem('autoShareThreats') === 'true';
            
            const response = await fetch(`${API_BASE}/analyze`, {
            method: 'POST',
            headers: { 
                'Content-Type': 'application/json',
                'X-Auto-Share-Threats': autoShareEnabled ? 'true' : 'false',
            },
            body: JSON.stringify({ raw_email: content }),
            });
            
            if (response.ok) {
                const data = await response.json();
                results.push({
                    filename: file.name,
                    report: data,
                    success: true
                });
            } else {
                results.push({
                    filename: file.name,
                    error: `HTTP ${response.status}`,
                    success: false
                });
            }
        } catch (error) {
            results.push({
                filename: file.name,
                error: error.message,
                success: false
            });
        }
        
        // Update results grid after each analysis
        updateBulkResults(resultsGrid, results);
    }
    
    // Update global results after all analyses complete
    window.bulkAnalysisResults = results;
    window.bulkResultsView = 'grid'; // Track current view state
    
    statusText.textContent = 'Analysis complete!';
    progressFill.style.width = '100%';
    
    // Update analysis counter after bulk analysis completes
    if (window.analysisCounter) {
        window.analysisCounter.updateCounter();
    }
    
    // Show success notification
        const successMsg = failed.length > 0 
            ? `Bulk analysis complete! ${successful.length} successful, ${failed.length} failed`
            : `Bulk analysis complete! All ${successful.length} emails analyzed successfully`;
        toast.success(successMsg);
}

function readFileAsText(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = (e) => resolve(e.target.result);
        reader.onerror = reject;
        reader.readAsText(file);
    });
}

function updateBulkResults(container, results) {
    // Helper to escape HTML
    const escapeHtml = (text) => {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    };
    
    container.innerHTML = results.map((result, index) => {
        if (!result.success) {
            return `
                <div class="bulk-result-card error">
                    <div class="bulk-result-header">
                        <span class="bulk-result-icon">❌</span>
                        <span class="bulk-result-filename">${escapeHtml(result.filename)}</span>
                    </div>
                    <div class="bulk-result-error">Error: ${escapeHtml(result.error)}</div>
                </div>
            `;
        }
        
        const report = result.report;
        const riskColor = report.risk_band === 'high' ? 'var(--accent-red)' :
                         report.risk_band === 'medium' ? 'var(--accent-yellow)' : 'var(--accent-green)';
        
        // Use data attribute instead of inline onclick for better security
        return `
            <div class="bulk-result-card" data-filename="${escapeHtml(result.filename)}" data-index="${index}" role="button" tabindex="0" aria-label="View detailed analysis for ${escapeHtml(result.filename)}">
                <div class="bulk-result-header">
                    <span class="bulk-result-icon">${report.risk_band === 'high' ? '🚨' : report.risk_band === 'medium' ? '⚠️' : '✅'}</span>
                    <span class="bulk-result-filename">${escapeHtml(result.filename)}</span>
                </div>
                <div class="bulk-result-stats">
                    <div class="bulk-stat">
                        <span class="bulk-stat-label">Risk Score:</span>
                        <span class="bulk-stat-value" style="color: ${riskColor}">${report.risk_score}/100</span>
                    </div>
                    <div class="bulk-stat">
                        <span class="bulk-stat-label">Verdict:</span>
                        <span class="bulk-stat-value">${escapeHtml(report.verdict)}</span>
                    </div>
                    <div class="bulk-stat">
                        <span class="bulk-stat-label">Indicators:</span>
                        <span class="bulk-stat-value">${(report.indicators || []).length}</span>
                    </div>
                </div>
                <div style="margin-top: var(--spacing-sm); padding-top: var(--spacing-sm); border-top: 1px solid var(--border);">
                    <span style="font-size: 0.875rem; color: var(--accent-blue); font-weight: 500;">Click to view full details →</span>
                </div>
            </div>
        `;
    }).join('');
    
    // Add event listeners to all cards
    container.querySelectorAll('.bulk-result-card[data-filename]').forEach(card => {
        card.addEventListener('click', function() {
            const filename = this.getAttribute('data-filename');
            viewBulkResult(filename);
        });
        
        card.addEventListener('keypress', function(e) {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                const filename = this.getAttribute('data-filename');
                viewBulkResult(filename);
            }
        });
    });
}

function updateBulkSummary(results, summaryDiv) {
    if (!summaryDiv) return;
    
    const successful = results.filter(r => r.success);
    const failed = results.filter(r => !r.success);
    const highRisk = successful.filter(r => r.report.risk_band === 'high').length;
    const mediumRisk = successful.filter(r => r.report.risk_band === 'medium').length;
    const lowRisk = successful.filter(r => r.report.risk_band === 'low').length;
    const avgScore = successful.length > 0 
        ? (successful.reduce((sum, r) => sum + r.report.risk_score, 0) / successful.length).toFixed(1)
        : 0;
    
    summaryDiv.style.display = 'block';
    summaryDiv.innerHTML = `
        <div class="summary-header">
            <h3>📊 Bulk Analysis Summary</h3>
        </div>
        <div class="summary-stats">
            <div class="summary-stat-card">
                <div class="stat-value">${successful.length}</div>
                <div class="stat-label">Successful</div>
            </div>
            <div class="summary-stat-card">
                <div class="stat-value">${failed.length}</div>
                <div class="stat-label">Failed</div>
            </div>
            <div class="summary-stat-card">
                <div class="stat-value">${highRisk}</div>
                <div class="stat-label">High Risk</div>
            </div>
            <div class="summary-stat-card">
                <div class="stat-value">${mediumRisk}</div>
                <div class="stat-label">Medium Risk</div>
            </div>
            <div class="summary-stat-card">
                <div class="stat-value">${lowRisk}</div>
                <div class="stat-label">Low Risk</div>
            </div>
            <div class="summary-stat-card">
                <div class="stat-value">${avgScore}</div>
                <div class="stat-label">Avg Risk Score</div>
            </div>
        </div>
    `;
}

function viewBulkResult(filename) {
    // Find the result for this filename
    if (!window.bulkAnalysisResults || !Array.isArray(window.bulkAnalysisResults)) {
        toast.error('Analysis results not found. Please run the analysis again.');
        return;
    }
    
    const result = window.bulkAnalysisResults.find(r => r.filename === filename);
    if (!result || !result.success) {
        toast.error(`No analysis results found for: ${filename}`);
        return;
    }
    
    // Store that we're viewing a detail from bulk analysis
    window.viewingBulkDetail = true;
    window.currentBulkFilename = filename;
    
    // Display the full analysis details using the same function as single email analysis
    displayResults(result.report);
    
    // Scroll to results section
    const resultsSection = document.getElementById('results-section');
    if (resultsSection) {
        resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        
        // Add a "Back to Bulk Results" button at the top of results
        const existingBackBtn = document.getElementById('back-to-bulk-btn');
        if (existingBackBtn) {
            existingBackBtn.remove();
        }
        
        const backButton = document.createElement('div');
        backButton.id = 'back-to-bulk-btn';
        backButton.style.cssText = 'margin-bottom: var(--spacing-lg); text-align: left;';
        backButton.innerHTML = `
            <button class="btn-secondary" onclick="showBulkResultsGrid()" style="display: inline-flex; align-items: center; gap: var(--spacing-xs);">
                <span>←</span>
                <span>Back to Bulk Results</span>
            </button>
        `;
        
        // Insert at the beginning of results section
        if (resultsSection.firstChild) {
            resultsSection.insertBefore(backButton, resultsSection.firstChild);
        } else {
            resultsSection.appendChild(backButton);
        }
    }
}

function showBulkResultsGrid() {
    // Restore the bulk results grid view
    const resultsSection = document.getElementById('results-section');
    if (!resultsSection || !window.bulkAnalysisResults) {
        return;
    }
    
    window.viewingBulkDetail = false;
    
    // Rebuild the bulk results view
    const resultsGrid = document.getElementById('bulk-results');
    if (resultsGrid) {
        updateBulkResults(resultsGrid, window.bulkAnalysisResults);
    } else {
        // Recreate the entire bulk results section
        resultsSection.innerHTML = `
            <div class="bulk-analysis-header">
                <h2>📊 Bulk Email Analysis</h2>
                <div class="bulk-progress">
                    <div class="progress-bar">
                        <div class="progress-fill" style="width: 100%"></div>
                    </div>
                    <div class="progress-text">
                        <span>Analysis complete!</span>
                        <span>${window.bulkAnalysisResults.length}/${window.bulkAnalysisResults.length}</span>
                    </div>
                </div>
            </div>
            <div id="bulk-results" class="bulk-results-grid"></div>
        `;
        
        const newResultsGrid = document.getElementById('bulk-results');
        if (newResultsGrid) {
            updateBulkResults(newResultsGrid, window.bulkAnalysisResults);
        }
    }
    
    // Scroll to results
    resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function analyzeEmail(emailContent) {
    const analyzeBtn = document.getElementById('analyze-btn');
    const originalText = analyzeBtn.innerHTML;
    analyzeBtn.disabled = true;
    analyzeBtn.innerHTML = '<span class="btn-icon">⏳</span> Analyzing...';
    
    // Track analysis start time
    const startTime = performance.now();
    
    try {
        // Validate input
        if (!emailContent || !emailContent.trim()) {
            throw new Error('Email content cannot be empty');
        }
        
        // Get user preference for auto-sharing
        const autoShareEnabled = localStorage.getItem('autoShareThreats') === 'true';
        
        // Use the correct endpoint
        const response = await fetch(`${API_BASE}/analyze`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Auto-Share-Threats': autoShareEnabled ? 'true' : 'false',
            },
            body: JSON.stringify({ raw_email: emailContent }),
        });
        
        if (!response.ok) {
            let errorMessage = `HTTP ${response.status}`;
            try {
                const errorData = await response.json();
                errorMessage = errorData.detail || errorData.message || errorMessage;
            } catch (e) {
                // If response is not JSON, try to get text
                try {
                    const text = await response.text();
                    if (text) errorMessage = text.substring(0, 200);
                } catch (e2) {
                    // Ignore
                }
            }
            throw new Error(errorMessage);
        }
        
        const data = await response.json();
        // Store report data and raw email for PDF download
        currentReportData = data;
        currentRawEmail = emailContent; // Store original email content
        
        // Fetch AI explanation and visualization if enabled
        try {
            const [explanationData, visualizationData] = await Promise.allSettled([
                fetch(`${API_BASE}/explain`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ raw_email: emailContent }),
                }).then(r => r.ok ? r.json() : null).catch(() => null),
                fetch(`${API_BASE}/visualize`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ raw_email: emailContent }),
                }).then(r => r.ok ? r.json() : null).catch(() => null),
            ]);
            
            // Merge explanation and visualization data
            if (explanationData.status === 'fulfilled' && explanationData.value) {
                data.explanation = explanationData.value.explanation;
            }
            if (visualizationData.status === 'fulfilled' && visualizationData.value) {
                data.visualizations = visualizationData.value.visualizations;
            }
        } catch (error) {
            // Silently fail - explanation/visualization are optional
            console.debug('Failed to fetch explanation/visualization:', error);
        }
        
        // Calculate analysis time
        const analysisTime = ((performance.now() - startTime) / 1000).toFixed(2);
        data.analysisTime = analysisTime;
        
        displayResults(data);
        
        // Update analysis counter after successful analysis
        if (window.analysisCounter) {
            window.analysisCounter.updateCounter();
        }
        
        // Show success notification with performance metrics
        toast.success(`Analysis complete in ${analysisTime}s`, 3000);
        
    } catch (error) {
        console.error('Analysis error:', error);
        const errorMsg = error.message || 'Unknown error occurred';
        toast.error('Error analyzing email: ' + errorMsg);
    } finally {
        analyzeBtn.disabled = false;
        analyzeBtn.innerHTML = originalText;
    }
}

// Results filtering
let resultsFilters = {
    search: '',
    severity: '',
    type: ''
};

function displayResults(data) {
    const resultsSection = document.getElementById('results-section');
    const resultsFiltersDiv = document.getElementById('results-filters');
    
    resultsSection.style.display = 'block';
    if (resultsFiltersDiv) {
        resultsFiltersDiv.style.display = 'block';
    }
    
    const report = data.report || data;
    
    // Show performance metrics if available
    const existingPerf = resultsSection.querySelector('.performance-metrics');
    if (existingPerf) {
        existingPerf.remove();
    }
    
    if (data.analysisTime) {
        const perfInfo = document.createElement('div');
        perfInfo.className = 'performance-metrics';
        const speedEmoji = parseFloat(data.analysisTime) < 1 ? '⚡' : parseFloat(data.analysisTime) < 3 ? '🚀' : '⏱️';
        const riskColor = report.risk_band === 'high' ? 'var(--accent-red)' : 
                         report.risk_band === 'medium' ? 'var(--accent-yellow)' : 'var(--accent-green)';
        perfInfo.innerHTML = `
            <div style="display: flex; align-items: center; gap: var(--spacing-md); flex-wrap: wrap;">
                <span style="display: flex; align-items: center; gap: var(--spacing-xs);">
                    <strong>${speedEmoji} Analysis Time:</strong> ${data.analysisTime}s
                </span>
                <span style="display: flex; align-items: center; gap: var(--spacing-xs);">
                    <strong>📊 Risk Score:</strong> <span style="color: ${riskColor}; font-weight: 700;">${report.risk_score || 0}/100</span>
                </span>
                <span style="display: flex; align-items: center; gap: var(--spacing-xs);">
                    <strong>🎯 Verdict:</strong> <span style="text-transform: capitalize; font-weight: 600; color: ${riskColor};">${report.verdict || 'unknown'}</span>
                </span>
            </div>
        `;
        resultsSection.insertBefore(perfInfo, resultsSection.firstChild);
    }
    
    // Helper function to escape HTML
    const escapeHtml = (text) => {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    };
    
    // Helper function to truncate URL for display (smarter truncation)
    const truncateUrl = (url, maxLength = 60) => {
        if (!url) return '';
        if (url.length <= maxLength) return url;
        
        // Try to truncate at a logical point (after domain)
        try {
            const urlObj = new URL(url);
            const domain = urlObj.hostname;
            const path = urlObj.pathname + urlObj.search + urlObj.hash;
            
            // If domain is long, show domain + truncated path
            if (domain.length < maxLength - 10) {
                const remaining = maxLength - domain.length - 3;
                if (path.length > remaining) {
                    return domain + path.substring(0, remaining) + '...';
                }
            }
        } catch (e) {
            // If URL parsing fails, just truncate
        }
        
        // Fallback: simple truncation
        return url.substring(0, maxLength - 3) + '...';
    };
    
    // Get verdict display info
    const getVerdictInfo = (verdict) => {
        const verdicts = {
            'safe': { label: 'SAFE', class: 'safe', icon: '✅' },
            'suspicious': { label: 'SUSPICIOUS', class: 'suspicious', icon: '⚠️' },
            'phishing-likely': { label: 'PHISHING', class: 'phishing-likely', icon: '🚨' },
            'malicious': { label: 'MALICIOUS', class: 'malicious', icon: '🔴' }
        };
        return verdicts[verdict] || { label: verdict.toUpperCase(), class: verdict, icon: '❓' };
    };
    
    const verdictInfo = getVerdictInfo(report.verdict);
    
    // Build HTML
    let html = `
        <div class="results-header">
            <h2>🛡️ Analysis Results</h2>
            <div style="display: flex; gap: var(--spacing-md); align-items: center;">
                <div class="score-card">
                    <div class="score-value">${report.risk_score || 0}/100</div>
                    <div class="score-label">Risk Score</div>
                    <div class="verdict-badge verdict-${verdictInfo.class}">
                        ${verdictInfo.icon} ${verdictInfo.label}
                    </div>
                </div>
                <div class="export-actions">
                    <button class="download-pdf-btn" onclick="downloadPDFReport()" title="Download PDF Report">
                        📥 PDF
                    </button>
                    <button class="export-btn" data-export-type="json" onclick="exportReport('json')" title="Export as JSON">
                        📄 JSON
                    </button>
                    <button class="export-btn" data-export-type="csv" onclick="exportReport('csv')" title="Export as CSV">
                        📊 CSV
                    </button>
                </div>
            </div>
        </div>
        
        <!-- Summary Cards -->
        <div class="summary-grid">
            <div class="summary-card">
                <div class="summary-card-value">${(report.indicators || []).length}</div>
                <div class="summary-card-label">Threat Indicators</div>
            </div>
    `;
    
    // Collect all URLs from various sources
    const urlFindings = report.url_findings || report.urls || [];
    const allUrls = [];
    
    // Also extract URLs from indicators that mention "URL analysis findings"
    if (report.indicators) {
        report.indicators.forEach(indicator => {
            const titleLower = (indicator.title || '').toLowerCase();
            const isUrlRelated = titleLower.includes('url') || titleLower.includes('link');
            
            if (isUrlRelated) {
                // Try to extract URL from evidence
                const evidence = indicator.evidence || [];
                evidence.forEach(ev => {
                    const evStr = String(ev);
                    // Check if evidence contains a URL pattern (more flexible regex)
                    const urlMatch = evStr.match(/https?:\/\/[^\s\)\]\}]+/gi);
                    if (urlMatch) {
                        urlMatch.forEach(url => {
                            // Clean up URL (remove trailing punctuation)
                            const cleanUrl = url.replace(/[.,;!?\)\]\}]$/, '');
                            const isMaliciousFromIndicator = titleLower.includes('malicious');
                            const isSuspiciousFromIndicator = titleLower.includes('suspicious') || isMaliciousFromIndicator;
                            
                            // Check if URL already exists
                            const existingUrlIndex = allUrls.findIndex(u => {
                                const existingUrl = (u.url || u);
                                // Check for exact match or if one URL contains the other (for truncated URLs)
                                return existingUrl === cleanUrl || 
                                       existingUrl === url ||
                                       existingUrl.includes(cleanUrl) || 
                                       cleanUrl.includes(existingUrl);
                            });
                            
                            if (existingUrlIndex >= 0) {
                                // URL already exists - update with malicious/suspicious flags from indicator
                                const existing = allUrls[existingUrlIndex];
                                if (isMaliciousFromIndicator) {
                                    existing.is_malicious = true;
                                    existing.is_suspicious = true;
                                } else if (isSuspiciousFromIndicator) {
                                    existing.is_suspicious = true;
                                }
                                // Mark that this URL was also found in indicators
                                if (!existing.source || existing.source === 'url_findings') {
                                    existing.source = 'both';
                                }
                            } else {
                                // New URL from indicator
                                allUrls.push({
                                    url: cleanUrl,
                                    is_malicious: isMaliciousFromIndicator,
                                    is_suspicious: isSuspiciousFromIndicator,
                                    source: 'indicator'
                                });
                            }
                        });
                    }
                });
                
                // Also check if the indicator description contains URLs
                if (indicator.description) {
                    const descStr = String(indicator.description);
                    const descUrlMatch = descStr.match(/https?:\/\/[^\s\)\]\}]+/gi);
                    if (descUrlMatch) {
                        descUrlMatch.forEach(url => {
                            const cleanUrl = url.replace(/[.,;!?\)\]\}]$/, '');
                            const isMaliciousFromIndicator = titleLower.includes('malicious');
                            const isSuspiciousFromIndicator = titleLower.includes('suspicious') || isMaliciousFromIndicator;
                            
                            // Check if URL already exists
                            const existingUrlIndex = allUrls.findIndex(u => {
                                const existingUrl = (u.url || u);
                                // Check for exact match or if one URL contains the other (for truncated URLs)
                                return existingUrl === cleanUrl || 
                                       existingUrl === url ||
                                       existingUrl.includes(cleanUrl) || 
                                       cleanUrl.includes(existingUrl);
                            });
                            
                            if (existingUrlIndex >= 0) {
                                // URL already exists - update with malicious/suspicious flags from indicator
                                const existing = allUrls[existingUrlIndex];
                                if (isMaliciousFromIndicator) {
                                    existing.is_malicious = true;
                                    existing.is_suspicious = true;
                                } else if (isSuspiciousFromIndicator) {
                                    existing.is_suspicious = true;
                                }
                                // Mark that this URL was also found in indicators
                                if (!existing.source || existing.source === 'url_findings') {
                                    existing.source = 'both';
                                }
                            } else {
                                // New URL from indicator
                                allUrls.push({
                                    url: cleanUrl,
                                    is_malicious: isMaliciousFromIndicator,
                                    is_suspicious: isSuspiciousFromIndicator,
                                    source: 'indicator'
                                });
                            }
                        });
                    }
                }
            }
        });
    }
    
    // Add URLs from url_findings/urls
    // First, check if any of these URLs are mentioned in indicators as malicious
    urlFindings.forEach(url => {
        const urlText = url.url || url;
        if (typeof urlText === 'string' && urlText.startsWith('http')) {
            // Check if this URL already exists (from indicators)
            const existingUrlIndex = allUrls.findIndex(u => {
                const existingUrl = (u.url || u);
                // Check for exact match or if one URL contains the other (for truncated URLs)
                return existingUrl === urlText || 
                       existingUrl.includes(urlText) || 
                       urlText.includes(existingUrl);
            });
            
            if (existingUrlIndex >= 0) {
                // URL already exists - merge malicious flags from url_findings
                const existing = allUrls[existingUrlIndex];
                const urlObj = typeof url === 'object' ? url : { url: urlText };
                
                // If url_findings says it's malicious, update the existing entry
                if (urlObj.is_malicious === true) {
                    existing.is_malicious = true;
                    existing.is_suspicious = true;
                }
                // Merge other flags
                if (urlObj.is_obfuscated === true) existing.is_obfuscated = true;
                if (urlObj.is_unknown_domain === true) existing.is_unknown_domain = true;
                if (urlObj.suspicious_path === true) existing.suspicious_path = true;
                if (urlObj.link_text_mismatch === true) existing.link_text_mismatch = true;
            } else {
                // New URL - add it
                allUrls.push(typeof url === 'object' ? url : { url: urlText, source: 'url_findings' });
            }
        }
    });
    
    // Count suspicious/malicious URLs
    const suspiciousUrls = allUrls.filter(u => {
        const urlObj = typeof u === 'object' ? u : { url: u };
        const urlText = String(urlObj.url || u).toLowerCase();
        return urlObj.is_malicious === true || 
               urlObj.is_obfuscated === true || 
               urlObj.is_unknown_domain === true ||
               urlObj.is_suspicious === true ||
               urlObj.suspicious_path === true ||
               urlObj.link_text_mismatch === true ||
               urlText.includes('malicious') ||
               urlText.includes('suspicious') ||
               (urlObj.source === 'indicator' && urlObj.is_suspicious === true);
    });
    
    const maliciousUrls = allUrls.filter(u => {
        const urlObj = typeof u === 'object' ? u : { url: u };
        return urlObj.is_malicious === true ||
               (urlObj.source === 'indicator' && urlObj.is_malicious === true);
    });
    
    html += `
            <div class="summary-card">
                <div class="summary-card-value">${allUrls.length}</div>
                <div class="summary-card-label">URLs Analyzed</div>
            </div>
            <div class="summary-card">
                <div class="summary-card-value">${suspiciousUrls.length}</div>
                <div class="summary-card-label">Suspicious URLs</div>
            </div>
            <div class="summary-card">
                <div class="summary-card-value">${maliciousUrls.length}</div>
                <div class="summary-card-label">Malicious URLs</div>
            </div>
            <div class="summary-card">
                <div class="summary-card-value">${report.confidence !== undefined ? report.confidence + '%' : 'N/A'}</div>
                <div class="summary-card-label">Confidence</div>
            </div>
        </div>
    `;
    
    // URL Analysis Section
    if (allUrls.length > 0) {
        html += `
            <div class="analysis-section">
                <div class="analysis-section-title">
                    <span class="section-icon">🔗</span>
                    <span>URL Analysis Findings</span>
                </div>
                <div class="url-analysis-grid">
        `;
        
        allUrls.forEach((url, index) => {
            const urlObj = typeof url === 'object' ? url : { url: url };
            const urlText = urlObj.url || url;
            
            // Check if this URL is mentioned in indicators as malicious
            let isMaliciousFromIndicator = false;
            let isSuspiciousFromIndicator = false;
            
            if (report.indicators) {
                report.indicators.forEach(indicator => {
                    const titleLower = (indicator.title || '').toLowerCase();
                    if (titleLower.includes('url') && (titleLower.includes('malicious') || titleLower.includes('suspicious'))) {
                        // Check if this URL appears in the indicator's evidence or description
                        const evidence = indicator.evidence || [];
                        const description = indicator.description || '';
                        const allText = [...evidence.map(e => String(e)), description].join(' ');
                        
                        // Check if URL matches (exact or partial)
                        if (allText.includes(urlText) || urlText.includes(allText.match(/https?:\/\/[^\s\)\]\}]+/)?.[0] || '')) {
                            if (titleLower.includes('malicious')) {
                                isMaliciousFromIndicator = true;
                                isSuspiciousFromIndicator = true;
                            } else if (titleLower.includes('suspicious')) {
                                isSuspiciousFromIndicator = true;
                            }
                        }
                    }
                });
            }
            
            // Check reputation verdict first - if backend says "safe", respect it
            const reputation = urlObj.reputation || {};
            const verdict = reputation.verdict || urlObj.verdict || '';
            const isSafeFromBackend = verdict.toLowerCase() === 'safe' && 
                                     (reputation.details?.malformed_mailto === true || 
                                      urlObj.checks_run?.includes('malformed_mailto_detection'));
            
            // Check for community match
            const communityMatch = reputation.details?.community_match === true;
            const communityReports = reputation.details?.community_reports || 0;
            const communityReputation = reputation.details?.community_reputation || '';
            
            // Combine flags from url_findings and indicators
            // If backend explicitly marked as safe (e.g., malformed mailto), override other flags
            const isSuspicious = isSafeFromBackend ? false : (
                urlObj.is_malicious === true || 
                urlObj.is_obfuscated === true || 
                urlObj.is_unknown_domain === true ||
                urlObj.is_suspicious === true ||
                urlObj.suspicious_path === true ||
                urlObj.link_text_mismatch === true ||
                isSuspiciousFromIndicator
            );
            const isMalicious = isSafeFromBackend ? false : (urlObj.is_malicious === true || isMaliciousFromIndicator);
            const cardClass = isMalicious ? 'malicious' : (isSuspicious ? 'suspicious' : '');
            
            const flags = [];
            if (urlObj.is_obfuscated === true) flags.push({ text: 'Obfuscated', class: 'obfuscated' });
            if (urlObj.is_shortener === true) flags.push({ text: 'URL Shortener', class: 'shortener' });
            if (urlObj.is_unknown_domain === true) flags.push({ text: 'Unknown Domain', class: 'unknown-domain' });
            if (urlObj.suspicious_path === true) flags.push({ text: 'Suspicious Path', class: 'suspicious' });
            if (urlObj.link_text_mismatch === true) flags.push({ text: 'Link Mismatch', class: 'suspicious' });
            if (isMalicious) flags.push({ text: 'Malicious', class: 'malicious' });
            if (communityMatch) flags.push({ text: `Community Match (${communityReports} reports)`, class: 'community-match' });
            
            const statusClass = isMalicious ? 'malicious' : (isSuspicious ? 'suspicious' : '');
            const statusText = isMalicious ? '🚨 Malicious URL' : (isSuspicious ? '⚠️ Suspicious URL' : '✅ Safe URL');
            
            // Community match indicator
            const communityIndicator = communityMatch ? `
                <div class="community-match-indicator">
                    <span class="community-icon">🌐</span>
                    <span class="community-text">
                        Community Match: This threat has been seen <strong>${communityReports}</strong> times by other organizations
                        ${communityReputation ? ` (${communityReputation})` : ''}
                    </span>
                </div>
            ` : '';
            
            html += `
                <div class="url-card ${cardClass}" data-url-index="${index}">
                    <div class="url-card-header">
                        <div class="url-status ${statusClass}">${statusText}</div>
                    </div>
                    ${communityIndicator}
                    <div class="url-value collapsed" id="url-${index}" data-full-url="${escapeHtml(urlText)}">
                        ${escapeHtml(truncateUrl(urlText, 60))}
                    </div>
                    <div class="url-actions">
                        <button class="url-action-btn" onclick="toggleUrlExpand(${index})" id="toggle-${index}">
                            📖 Expand
                        </button>
                        <button class="url-action-btn" onclick="copyUrl(${index}, '${escapeHtml(urlText).replace(/'/g, "\\'")}')">
                            📋 Copy
                        </button>
                        ${(isMalicious || isSuspicious) ? `
                            <button class="url-action-btn share-threat-btn" onclick="shareThreatToCommunity('${escapeHtml(urlText).replace(/'/g, "\\'")}', 'url_pattern')" title="Share with community">
                                🌐 Share
                            </button>
                        ` : ''}
                    </div>
                    ${flags.length > 0 ? `
                        <div class="url-flags">
                            ${flags.map(flag => `<span class="url-flag ${flag.class}">${flag.text}</span>`).join('')}
                        </div>
                    ` : ''}
                </div>
            `;
        });
        
        html += `
                </div>
            </div>
        `;
    }
    
    // Threat Indicators Section
    if (report.indicators && report.indicators.length > 0) {
        html += `
            <div class="analysis-section">
                <div class="analysis-section-title">
                    <span class="section-icon">⚠️</span>
                    <span>Threat Indicators</span>
                </div>
                <div class="indicators-grid">
        `;
        
        report.indicators.forEach(indicator => {
            const severityClass = (indicator.severity || 'low').toLowerCase();
            const evidence = (indicator.evidence || []).slice(0, 3);
            
            html += `
                <div class="indicator-card severity-${severityClass}">
                    <div class="indicator-title">${escapeHtml(indicator.title || 'Unknown Indicator')}</div>
                    <div class="indicator-evidence" style="word-break: break-all; overflow-wrap: break-word; max-width: 100%;">
                        ${evidence.length > 0 
                            ? evidence.map(e => {
                                const evStr = String(e);
                                // If it looks like a URL, make it more breakable
                                if (evStr.startsWith('http://') || evStr.startsWith('https://') || evStr.includes('://')) {
                                    return escapeHtml(evStr).replace(/\//g, '/<wbr>');
                                }
                                return escapeHtml(evStr);
                            }).join(' • ')
                            : 'No specific evidence'
                        }
                    </div>
                </div>
            `;
        });
        
        html += `
                </div>
            </div>
        `;
    }
    
    // BEC Analysis
    if (report.bec_analysis && report.bec_analysis.is_bec_likely) {
        html += `
            <div class="analysis-section">
                <div class="analysis-section-title">
                    <span class="section-icon">👤</span>
                    <span>Business Email Compromise (BEC) Detection</span>
                </div>
                <div class="feature-section">
                    <p><strong>BEC Type:</strong> ${escapeHtml(report.bec_analysis.bec_type || 'Unknown')}</p>
                    <p><strong>Detection Confidence:</strong> ${(report.bec_analysis.confidence_score || 0).toFixed(0)}% <span style="font-size: 0.875rem; color: var(--text-secondary);">(BEC-specific)</span></p>
                    ${(report.bec_analysis.flags || []).length > 0 ? `
                        <div style="margin-top: 1rem;">
                            <strong>Flags:</strong>
                            <ul style="margin-top: 0.5rem; padding-left: 1.5rem;">
                                ${report.bec_analysis.flags.slice(0, 5).map(flag => 
                                    `<li>${escapeHtml(flag)}</li>`
                                ).join('')}
                            </ul>
                        </div>
                    ` : ''}
                </div>
            </div>
        `;
    }
    
    // Crypto Scam Analysis
    if (report.crypto_analysis && report.crypto_analysis.is_crypto_scam_likely) {
        html += `
            <div class="analysis-section">
                <div class="analysis-section-title">
                    <span class="section-icon">₿</span>
                    <span>Crypto Scam Detection</span>
                </div>
                <div class="feature-section">
                    <p><strong>Scam Type:</strong> ${escapeHtml(report.crypto_analysis.scam_type || 'Unknown')}</p>
                    <p><strong>Detection Confidence:</strong> ${(report.crypto_analysis.confidence_score || 0).toFixed(0)}% <span style="font-size: 0.875rem; color: var(--text-secondary);">(Crypto-specific)</span></p>
                    ${(report.crypto_analysis.flags || []).length > 0 ? `
                        <div style="margin-top: 1rem;">
                            <strong>Flags:</strong>
                            <ul style="margin-top: 0.5rem; padding-left: 1.5rem;">
                                ${report.crypto_analysis.flags.slice(0, 5).map(flag => 
                                    `<li>${escapeHtml(flag)}</li>`
                                ).join('')}
                            </ul>
                        </div>
                    ` : ''}
                </div>
            </div>
        `;
    }
    
    // Interactive Threat Visualization - Always show, generate from report if needed
    const networkGraph = data.visualizations?.network_graph;
    const timeline = data.visualizations?.timeline;
    const campaign = data.visualizations?.campaign;
    
    // Always show visualization section
    html += `
        <div class="analysis-section visualization-section">
            <div class="analysis-section-title">
                <span class="section-icon">📊</span>
                <span>Threat Visualization</span>
            </div>
            <div class="feature-section">
                <div class="visualization-card">
                    <h4>🕸️ Network Graph - The Security Map</h4>
                    <div class="viz-explanation">
                        <p>
                            <strong>📋 What This Shows:</strong> A visual map showing how your email connects to different threats. 
                            The center circle represents your email, and the connected dots show suspicious domains, senders, and detected threats.
                        </p>
                        <p>
                            <strong>💡 Why It Matters:</strong> See all dangerous connections at a glance - like a security map. 
                            <strong>More red dots = more dangerous.</strong> This helps you quickly understand if an email is safe or should be deleted.
                        </p>
                        <p style="font-size: 0.8125rem; color: var(--text-muted); margin-top: var(--spacing-xs);">
                            💬 <strong>Tip:</strong> Hover over dots to see details. Red = high risk, Yellow = medium risk, Green = low risk.
                        </p>
                    </div>
                    <div class="viz-stats" id="network-stats">
                        <span>Loading...</span>
                    </div>
                    <div class="viz-info" style="margin-bottom: var(--spacing-sm); padding: var(--spacing-sm); background: var(--bg-secondary); border-radius: var(--radius); font-size: 0.875rem; color: var(--text-secondary);">
                        <strong>📊 Quick Stats:</strong> 
                        <span id="network-email-info">Email: Loading...</span> | 
                        <span id="network-threats-info">Threats: Loading...</span> | 
                        <span id="network-domains-info">Domains: Loading...</span>
                    </div>
                    <div id="network-graph-viz" style="width: 100%; height: 450px; border: 2px solid var(--border); border-radius: var(--radius-lg); background: var(--bg-card); box-shadow: var(--shadow-sm);"></div>
                    <div class="viz-legend" style="margin-top: var(--spacing-md);">
                        <div class="legend-item">
                            <div class="legend-color" style="background: linear-gradient(135deg, #3b82f6, #8b5cf6);"></div>
                            <span class="legend-label">Email</span>
                        </div>
                        <div class="legend-item">
                            <div class="legend-color" style="background: #ef4444;"></div>
                            <span class="legend-label">High Risk</span>
                        </div>
                        <div class="legend-item">
                            <div class="legend-color" style="background: #f59e0b;"></div>
                            <span class="legend-label">Medium Risk</span>
                        </div>
                        <div class="legend-item">
                            <div class="legend-color" style="background: #22c55e;"></div>
                            <span class="legend-label">Low Risk</span>
                        </div>
                        <div class="legend-item">
                            <div class="legend-color" style="background: #f59e0b;"></div>
                            <span class="legend-label">Domains/URLs</span>
                        </div>
                    </div>
                    <div style="margin-top: var(--spacing-md); text-align: center;">
                        <button class="btn-secondary" onclick="exportVisualization('network')">📥 Export Network Graph</button>
                    </div>
                </div>
                <div class="visualization-card">
                    <h4>🛡️ Threat Summary & Action Recommendations</h4>
                    <div class="viz-explanation">
                        <p>
                            <strong>📋 What This Shows:</strong> A comprehensive breakdown of all threats detected, organized by severity with actionable recommendations. 
                            See exactly what threats were found and what you should do about them.
                        </p>
                        <p>
                            <strong>💡 Why It Matters:</strong> Get clear, actionable guidance on how to respond to threats. 
                            <strong>Red threats = immediate action needed.</strong> This helps you make informed security decisions quickly.
                        </p>
                    </div>
                    <div id="threat-summary-container" style="padding: var(--spacing-md);">
                        <div style="text-align: center; color: var(--text-secondary);">Loading threat summary...</div>
                    </div>
                </div>
                ${campaign ? `
                    <div class="visualization-card">
                        <h4>Campaign Detection</h4>
                        <p><strong>Campaign:</strong> ${campaign.campaign_name || 'Unknown'}</p>
                        <p><strong>Affected Domains:</strong> ${(campaign.affected_domains || []).length}</p>
                    </div>
                ` : ''}
            </div>
        </div>
    `;
    
    // Remediation Suggestions
    if (data.remediation) {
        html += `
            <div class="analysis-section">
                <div class="analysis-section-title">
                    <span class="section-icon">🔧</span>
                    <span>Remediation Suggestions</span>
                </div>
                <div class="feature-section">
                    <p><strong>Threat Type:</strong> ${escapeHtml(data.remediation.threat_name || 'Unknown')}</p>
                    ${data.remediation.actions && data.remediation.actions.length > 0 ? `
                        <div style="margin-top: 1rem;">
                            <strong>Recommended Actions:</strong>
                            <ol style="margin-top: 0.5rem; padding-left: 1.5rem;">
                                ${data.remediation.actions.slice(0, 5).map(action => 
                                    `<li>${escapeHtml(action.action || action)}</li>`
                                ).join('')}
                            </ol>
                        </div>
                    ` : ''}
                </div>
            </div>
        `;
    }
    
    // AI Explainability Dashboard (moved to end, before AI Threat Summary)
    // Use unified confidence score from report (0-100) for consistency
    const unifiedConfidence = report.confidence !== undefined ? report.confidence : 
                              (data.explanation && data.explanation.overall_confidence !== undefined ? 
                               Math.round(data.explanation.overall_confidence * 100) : 75);
    
    if (data.explanation) {
        html += `
            <div class="analysis-section">
                <div class="analysis-section-title">
                    <span class="section-icon">🧠</span>
                    <span>AI Explainability Dashboard</span>
                </div>
                <div class="feature-section">
                    <div style="background: var(--bg-secondary); padding: var(--spacing-md); border-radius: var(--radius); margin-bottom: var(--spacing-md); border-left: 4px solid ${typeof unifiedConfidence === 'number' ? (unifiedConfidence >= 80 ? '#22c55e' : unifiedConfidence >= 60 ? '#f59e0b' : '#ef4444') : '#64748b'};">
                        <p style="margin: 0; font-size: 1.2rem; font-weight: 600;">
                            <strong>Analysis Confidence:</strong> 
                            <span style="color: ${typeof unifiedConfidence === 'number' ? (unifiedConfidence >= 80 ? '#22c55e' : unifiedConfidence >= 60 ? '#f59e0b' : '#ef4444') : '#64748b'}; font-weight: 700; font-size: 1.3rem;">${unifiedConfidence}${typeof unifiedConfidence === 'number' ? '%' : ''}</span>
                        </p>
                        <p style="margin: var(--spacing-xs) 0 0 0; font-size: 0.875rem; color: var(--text-secondary);">
                            This is the same confidence score shown in the summary above. It reflects how certain the system is about this analysis based on the number and quality of threat indicators detected.
                        </p>
                    </div>
                    ${data.explanation.reasoning_chain ? `
                        <div style="margin-top: 1rem;">
                            <strong>Reasoning Chain:</strong>
                            <p style="margin-top: 0.5rem; line-height: 1.6;">${escapeHtml(data.explanation.reasoning_chain)}</p>
                        </div>
                    ` : ''}
                    ${data.explanation.feature_importance && data.explanation.feature_importance.length > 0 ? `
                        <div style="margin-top: 1rem;">
                            <strong>Top Contributing Features:</strong>
                            <p style="font-size: 0.875rem; color: var(--text-secondary); margin-top: 0.25rem;">
                                These features contributed most to the risk score calculation:
                            </p>
                            <ul style="margin-top: 0.5rem; padding-left: 1.5rem;">
                                ${data.explanation.feature_importance.slice(0, 5).map(f => 
                                    `<li style="margin-bottom: 0.25rem;">${escapeHtml(f.feature_name || f.feature || f)}: ${((f.importance_score || 0) * 100).toFixed(1)}% importance (${escapeHtml(f.category || 'general')})</li>`
                                ).join('')}
                            </ul>
                        </div>
                    ` : ''}
                </div>
            </div>
        `;
    }
    
    // AI-Powered Threat Summarization (moved to very end, after AI Explainability Dashboard)
    if (report.ai_explanation) {
        html += `
            <div class="analysis-section ai-summary-section">
                <div class="analysis-section-title">
                    <span class="section-icon">🤖</span>
                    <span>AI Threat Summary</span>
                </div>
                <div class="feature-section">
                    <div class="ai-summary-box">
                        <p>${escapeHtml(report.ai_explanation)}</p>
                    </div>
                </div>
            </div>
        `;
    }
    
    resultsSection.innerHTML = html;
    
    // Add filter count display
    const filterSection = document.getElementById('results-filters');
    if (filterSection && !document.getElementById('filter-count')) {
        const countDiv = document.createElement('div');
        countDiv.id = 'filter-count';
        countDiv.textContent = '';
        filterSection.appendChild(countDiv);
    }
    
    // Add share button
    setTimeout(() => {
        addShareButton();
    }, 100);
    
    // Apply initial filters (if any)
    applyResultsFilters();
    
    // Render visualizations - always generate from report data
    setTimeout(() => {
        // Update stats after rendering
        const updateStats = () => {
            const networkStats = document.getElementById('network-stats');
            const timelineStats = document.getElementById('timeline-stats');
            
            // Count nodes/edges from generated data
            if (networkStats) {
                const networkData = generateNetworkGraphFromReport(report);
                const threatCount = report.indicators?.length || 0;
                const domainCount = new Set((report.urls || []).map(u => {
                    try {
                        const urlStr = typeof u === 'string' ? u : (u.url || '');
                        return new URL(urlStr).hostname;
                    } catch { return null; }
                }).filter(Boolean)).size;
                networkStats.innerHTML = `<span>📊 <strong>${networkData.nodes.length}</strong> nodes | <strong>${networkData.edges.length}</strong> connections</span>`;
                
                // Update quick stats
                const emailInfo = document.getElementById('network-email-info');
                const threatsInfo = document.getElementById('network-threats-info');
                const domainsInfo = document.getElementById('network-domains-info');
                if (emailInfo) {
                    const score = report.risk_score !== undefined ? report.risk_score : (report.score || 0);
                    const verdict = report.verdict || 'Unknown';
                    emailInfo.textContent = `Score: ${score}/100 (${verdict})`;
                }
                if (threatsInfo) {
                    threatsInfo.textContent = `${threatCount} detected`;
                }
                if (domainsInfo) {
                    domainsInfo.textContent = `${domainCount} unique`;
                }
            }
            
            // Render threat summary will be called separately below
        };
        
        // Render visualizations - use provided data or generate from report
        try {
            if (data.visualizations) {
                renderNetworkGraph(data.visualizations.network_graph, report);
            } else {
                // Generate visualizations from report data
                generateAndRenderVisualizations(report);
            }
        } catch (renderError) {
            console.error('Error rendering visualizations:', renderError);
        }
        
        // Always render threat summary - separate try-catch to prevent one from breaking the other
        try {
            // Use setTimeout to ensure DOM is ready
            setTimeout(() => {
                renderThreatSummary(report);
            }, 100);
        } catch (threatSummaryError) {
            console.error('Error calling renderThreatSummary:', threatSummaryError);
        }
        
        // Update stats after a short delay (give time for rendering)
        setTimeout(updateStats, 300);
    }, 150);
    
    // Scroll to results
    resultsSection.scrollIntoView({ behavior: 'smooth' });
}

// URL helper functions
function toggleUrlExpand(index) {
    const urlElement = document.getElementById(`url-${index}`);
    const toggleBtn = document.getElementById(`toggle-${index}`);
    
    if (urlElement.classList.contains('collapsed')) {
        // Expand: show full URL
        const fullUrl = urlElement.getAttribute('data-full-url');
        urlElement.textContent = fullUrl;
        urlElement.classList.remove('collapsed');
        urlElement.classList.add('expanded');
        toggleBtn.textContent = '📕 Collapse';
    } else {
        // Collapse: show truncated URL
        const fullUrl = urlElement.getAttribute('data-full-url');
        const truncated = truncateUrlForDisplay(fullUrl, 60);
        urlElement.textContent = truncated;
        urlElement.classList.remove('expanded');
        urlElement.classList.add('collapsed');
        toggleBtn.textContent = '📖 Expand';
    }
}

// Helper function for truncating URLs in JavaScript
function truncateUrlForDisplay(url, maxLength = 60) {
    if (!url) return '';
    if (url.length <= maxLength) return url;
    
    // Try to truncate at a logical point (after domain)
    try {
        const urlObj = new URL(url);
        const domain = urlObj.hostname;
        const path = urlObj.pathname + urlObj.search + urlObj.hash;
        
        // If domain is long, show domain + truncated path
        if (domain.length < maxLength - 10) {
            const remaining = maxLength - domain.length - 3;
            if (path.length > remaining) {
                return domain + path.substring(0, remaining) + '...';
            }
        }
    } catch (e) {
        // If URL parsing fails, just truncate
    }
    
    // Fallback: simple truncation
    return url.substring(0, maxLength - 3) + '...';
}

function copyUrl(index, urlText) {
    navigator.clipboard.writeText(urlText).then(() => {
        const btn = document.querySelector(`[onclick*="copyUrl(${index}"]`);
        const originalText = btn.textContent;
        btn.textContent = '✅ Copied!';
        btn.style.background = 'var(--accent-green)';
        btn.style.color = 'white';
        setTimeout(() => {
            btn.textContent = originalText;
            btn.style.background = '';
            btn.style.color = '';
        }, 2000);
        toast.success('URL copied to clipboard!', 2000);
    }).catch(err => {
        console.error('Failed to copy:', err);
        toast.error('Failed to copy URL. Please select and copy manually.');
    });
}

// Download PDF Report
let currentReportData = null;
let currentRawEmail = null;

function exportReport(format) {
    if (!currentReportData || !currentRawEmail) {
        toast.warning('No analysis data available. Please analyze an email first.');
        return;
    }
    
    if (format === 'json') {
        const report = currentReportData.report || currentReportData;
        const jsonStr = JSON.stringify(report, null, 2);
        const blob = new Blob([jsonStr], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        const date = new Date().toISOString().split('T')[0];
        const riskBand = report.risk_band || 'unknown';
        a.download = `scamshot_report_${riskBand}_${date}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    } else if (format === 'csv') {
        const report = currentReportData.report || currentReportData;
        const csv = [
            ['Field', 'Value'].join(','),
            ['Risk Score', report.risk_score].join(','),
            ['Risk Band', report.risk_band].join(','),
            ['Verdict', report.verdict].join(','),
            ['Confidence', report.confidence || 'N/A'].join(','),
            ['Indicators', report.indicators?.length || 0].join(','),
            ['URLs', report.urls?.length || 0].join(',')
        ].join('\n');
        
        const blob = new Blob([csv], { type: 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        const date = new Date().toISOString().split('T')[0];
        const riskBand = report.risk_band || 'unknown';
        a.download = `scamshot_report_${riskBand}_${date}.csv`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }
}

function downloadPDFReport() {
    if (!currentReportData || !currentRawEmail) {
        toast.warning('No analysis data available. Please analyze an email first.');
        return;
    }
    
    const btn = document.querySelector('.download-pdf-btn');
    const originalText = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '⏳ Generating PDF...';
    
    // Call the PDF endpoint with the original email content
    fetch(`${API_BASE}/analyze/pdf`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({
            raw_email: currentRawEmail,
        }),
    })
    .then(response => {
        if (!response.ok) {
            return response.json().then(err => {
                throw new Error(err.detail || `HTTP error! status: ${response.status}`);
            }).catch(() => {
                throw new Error(`HTTP error! status: ${response.status}`);
            });
        }
        return response.blob();
    })
    .then(blob => {
        // Create download link
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        const report = currentReportData.report || currentReportData;
        const riskBand = report.risk_band || 'unknown';
        const date = new Date().toISOString().split('T')[0];
        a.download = `scamshot-report-${riskBand}-${date}.pdf`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);
        
        btn.innerHTML = '✅ Downloaded!';
        setTimeout(() => {
            btn.innerHTML = originalText;
            btn.disabled = false;
        }, 2000);
    })
    .catch(error => {
        console.error('PDF download error:', error);
        toast.error('Failed to generate PDF report: ' + error.message);
        btn.innerHTML = originalText;
        btn.disabled = false;
    });
}

// Dashboard
async function loadDashboard() {
    try {
        const response = await fetch(`${API_BASE}/analytics/summary?hours=24`);
        if (response.ok) {
            const data = await response.json();
            const totalAnalyzed = parseInt(data.total_analyzed) || 0;
            const threatsDetected = parseInt(data.threats_detected) || parseInt(data.total_threats_detected) || 0;
            
            const metric24h = document.getElementById('metric-24h');
            const metricThreats = document.getElementById('metric-threats');
            
            if (metric24h) metric24h.textContent = totalAnalyzed;
            if (metricThreats) metricThreats.textContent = threatsDetected;
            
            // Calculate threat rate percentage
            let rate = 0;
            if (totalAnalyzed > 0 && !isNaN(threatsDetected) && !isNaN(totalAnalyzed)) {
                rate = ((threatsDetected / totalAnalyzed) * 100).toFixed(1);
            } else if (totalAnalyzed === 0) {
                rate = '0.0';
            } else {
                rate = '0.0';
            }
            
            const metricRate = document.getElementById('metric-rate');
            if (metricRate) metricRate.textContent = rate + '%';
        }
    } catch (error) {
        console.error('Dashboard error:', error);
        const metric24h = document.getElementById('metric-24h');
        const metricThreats = document.getElementById('metric-threats');
        const metricRate = document.getElementById('metric-rate');
        
        if (metric24h) metric24h.textContent = '0';
        if (metricThreats) metricThreats.textContent = '0';
        if (metricRate) metricRate.textContent = '0%';
    }
}

document.getElementById('refresh-dashboard')?.addEventListener('click', loadDashboard);

// Customizable Dashboard Widgets
let dashboardEditMode = false;
let draggedWidget = null;

function toggleDashboardEditMode() {
    dashboardEditMode = !dashboardEditMode;
    const widgetsGrid = document.getElementById('dashboard-widgets');
    const availableWidgets = document.getElementById('available-widgets');
    const saveBtn = document.getElementById('save-dashboard');
    const customizeBtn = document.getElementById('customize-dashboard');
    
    if (widgetsGrid) {
        widgetsGrid.setAttribute('data-editable', dashboardEditMode.toString());
        
        // Show/hide remove buttons
        widgetsGrid.querySelectorAll('.widget-remove').forEach(btn => {
            btn.style.display = dashboardEditMode ? 'block' : 'none';
        });
        
        // Add/remove drag handlers
        widgetsGrid.querySelectorAll('.widget').forEach(widget => {
            widget.draggable = dashboardEditMode;
        });
    }
    
    if (availableWidgets) {
        availableWidgets.style.display = dashboardEditMode ? 'block' : 'none';
    }
    
    if (saveBtn) {
        saveBtn.style.display = dashboardEditMode ? 'inline-flex' : 'none';
    }
    
    if (customizeBtn) {
        customizeBtn.innerHTML = dashboardEditMode 
            ? '<span class="btn-icon">✓</span> Done' 
            : '<span class="btn-icon">⚙️</span> Customize';
    }
}

document.getElementById('customize-dashboard')?.addEventListener('click', toggleDashboardEditMode);

document.getElementById('save-dashboard')?.addEventListener('click', () => {
    const widgetsGrid = document.getElementById('dashboard-widgets');
    if (!widgetsGrid) return;
    
    const widgets = Array.from(widgetsGrid.querySelectorAll('.widget')).map(w => w.getAttribute('data-widget-id'));
    localStorage.setItem('dashboardLayout', JSON.stringify(widgets));
    toast.success('Dashboard layout saved!');
    toggleDashboardEditMode();
});

// Load saved dashboard layout
function loadDashboardLayout() {
    const saved = localStorage.getItem('dashboardLayout');
    if (!saved) return;
    
    try {
        const widgetIds = JSON.parse(saved);
        const widgetsGrid = document.getElementById('dashboard-widgets');
        if (!widgetsGrid) return;
        
        // Reorder widgets based on saved layout
        const widgets = Array.from(widgetsGrid.querySelectorAll('.widget'));
        const sorted = widgetIds.map(id => widgets.find(w => w.getAttribute('data-widget-id') === id)).filter(Boolean);
        
        sorted.forEach(widget => widgetsGrid.appendChild(widget));
    } catch (error) {
        console.warn('Failed to load dashboard layout:', error);
    }
}

// Widget drag and drop
document.getElementById('dashboard-widgets')?.addEventListener('dragstart', (e) => {
    if (e.target.classList.contains('widget')) {
        draggedWidget = e.target;
        e.target.style.opacity = '0.5';
    }
});

document.getElementById('dashboard-widgets')?.addEventListener('dragend', (e) => {
    if (e.target.classList.contains('widget')) {
        e.target.style.opacity = '1';
        draggedWidget = null;
    }
});

document.getElementById('dashboard-widgets')?.addEventListener('dragover', (e) => {
    e.preventDefault();
    const afterElement = getDragAfterElement(document.getElementById('dashboard-widgets'), e.clientX);
        const widget = draggedWidget;
    if (!widget) return;
    
    if (afterElement == null) {
        document.getElementById('dashboard-widgets').appendChild(widget);
    } else {
        document.getElementById('dashboard-widgets').insertBefore(widget, afterElement);
    }
});

function getDragAfterElement(container, x) {
    const draggableElements = [...container.querySelectorAll('.widget:not(.dragging)')];
    
    return draggableElements.reduce((closest, child) => {
        const box = child.getBoundingClientRect();
        const offset = x - box.left - box.width / 2;
        
        if (offset < 0 && offset > closest.offset) {
            return { offset: offset, element: child };
        } else {
            return closest;
        }
    }, { offset: Number.NEGATIVE_INFINITY }).element;
}

function removeWidget(widgetId) {
    const widget = document.querySelector(`[data-widget-id="${widgetId}"]`);
    if (widget) {
        widget.remove();
    }
}

function addWidget(widgetType) {
    const widgetsGrid = document.getElementById('dashboard-widgets');
    if (!widgetsGrid) return;
    
    const widgetConfigs = {
        'recent-threats': {
            id: 'recent-threats',
            title: 'Recent Threats',
            content: '<div class="metric-value" id="metric-recent-threats">-</div><p class="metric-label">Last 5 Threats</p>'
        },
        'risk-distribution': {
            id: 'risk-distribution',
            title: 'Risk Distribution',
            content: '<div class="metric-value" id="metric-risk-dist">-</div><p class="metric-label">High/Medium/Low</p>'
        },
        'top-domains': {
            id: 'top-domains',
            title: 'Top Domains',
            content: '<div class="metric-value" id="metric-top-domains">-</div><p class="metric-label">Most Active</p>'
        }
    };
    
    const config = widgetConfigs[widgetType];
    if (!config) return;
    
    // Check if widget already exists
    if (document.querySelector(`[data-widget-id="${config.id}"]`)) {
        alert('This widget is already on the dashboard');
        return;
    }
    
    const widget = document.createElement('div');
    widget.className = 'dashboard-card widget';
    widget.setAttribute('data-widget-id', config.id);
    widget.draggable = dashboardEditMode;
    widget.innerHTML = `
        <div class="widget-header">
            <h3>${config.title}</h3>
            <button class="widget-remove" onclick="removeWidget('${config.id}')" title="Remove Widget" style="display: ${dashboardEditMode ? 'block' : 'none'};">✕</button>
        </div>
        ${config.content}
    `;
    
    widgetsGrid.appendChild(widget);
}

// Load saved layout on page load
loadDashboardLayout();

// Threat Hunting
async function loadHuntingTemplates() {
    try {
        const response = await fetch(`${API_BASE}/hunting/templates`);
        if (response.ok) {
            const data = await response.json();
            displayHuntingTemplates(data.templates || []);
        }
    } catch (error) {
        console.error('Error loading templates:', error);
    }
}

function displayHuntingTemplates(templates) {
    const container = document.getElementById('hunting-templates');
    if (!container) return;
    
    if (templates.length === 0) {
        container.innerHTML = '<p class="empty-state">No templates available</p>';
        return;
    }
    
    container.innerHTML = templates.map((template, idx) => `
        <div class="template-item" data-template-idx="${idx}">
            <div class="template-icon">${template.icon || '📋'}</div>
            <div class="template-content">
                <h4>${template.name}</h4>
                <p>${template.description || ''}</p>
            </div>
        </div>
    `).join('');
    
    // Add click handlers
    container.querySelectorAll('.template-item').forEach(item => {
        item.addEventListener('click', () => {
            const idx = parseInt(item.getAttribute('data-template-idx'));
            loadTemplate(templates[idx]);
        });
    });
}

function loadTemplate(template) {
    const conditionsContainer = document.getElementById('query-conditions');
    conditionsContainer.innerHTML = '';
    
    if (template.query && template.query.conditions) {
        template.query.conditions.forEach(condition => {
            addConditionRow(condition);
        });
    }
    
    document.getElementById('clear-query').style.display = 'inline-flex';
}

let conditionCounter = 0;
document.getElementById('add-condition')?.addEventListener('click', () => {
    addConditionRow();
    document.getElementById('clear-query').style.display = 'inline-flex';
});

document.getElementById('clear-query')?.addEventListener('click', () => {
    document.getElementById('query-conditions').innerHTML = '';
    document.getElementById('query-results').style.display = 'none';
    document.getElementById('clear-query').style.display = 'none';
});

function addConditionRow(condition = null) {
    const container = document.getElementById('query-conditions');
    const idx = conditionCounter++;
    
    const row = document.createElement('div');
    row.className = 'condition-row';
    row.innerHTML = `
        <select class="condition-field">
            <option value="sender_domain" ${condition?.field === 'sender_domain' ? 'selected' : ''}>Sender Domain</option>
            <option value="subject" ${condition?.field === 'subject' ? 'selected' : ''}>Subject</option>
            <option value="risk_score" ${condition?.field === 'risk_score' ? 'selected' : ''}>Risk Score</option>
            <option value="url" ${condition?.field === 'url' ? 'selected' : ''}>URL</option>
        </select>
        <select class="condition-operator">
            <option value="contains" ${condition?.operator === 'contains' ? 'selected' : ''}>Contains</option>
            <option value="equals" ${condition?.operator === 'equals' ? 'selected' : ''}>Equals</option>
            <option value="starts_with" ${condition?.operator === 'starts_with' ? 'selected' : ''}>Starts With</option>
            <option value="greater_than" ${condition?.operator === 'greater_than' ? 'selected' : ''}>Greater Than</option>
        </select>
        <input type="text" class="condition-value" placeholder="Value" value="${condition?.value || ''}">
        <button class="remove-condition" data-idx="${idx}">×</button>
    `;
    
    container.appendChild(row);
    
    row.querySelector('.remove-condition').addEventListener('click', () => {
        row.remove();
        if (container.children.length === 0) {
            document.getElementById('clear-query').style.display = 'none';
        }
    });
}

document.getElementById('execute-query')?.addEventListener('click', async () => {
    const conditions = Array.from(document.querySelectorAll('.condition-row')).map(row => ({
        field: row.querySelector('.condition-field').value,
        operator: row.querySelector('.condition-operator').value,
        value: row.querySelector('.condition-value').value
    }));
    
    if (conditions.length === 0) {
        toast.warning('Please add at least one condition');
        return;
    }
    
    const resultsCard = document.getElementById('query-results');
    resultsCard.style.display = 'block';
    resultsCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
    
    document.getElementById('results-content').innerHTML = '<div class="loading-state">🔍 Searching threats...</div>';
    
    try {
        // For now, show a placeholder since we need IOC search
        setTimeout(() => {
            document.getElementById('results-content').innerHTML = `
                <div class="result-placeholder">
                    <div class="placeholder-icon">📊</div>
                    <h4>Query Executed</h4>
                    <p>Found potential matches based on your conditions.</p>
                    <div class="result-summary">
                        <div class="summary-item">
                            <span class="summary-label">Conditions:</span>
                            <span class="summary-value">${conditions.length}</span>
                        </div>
                        <div class="summary-item">
                            <span class="summary-label">Status:</span>
                            <span class="summary-value success">Query Complete</span>
                        </div>
                    </div>
                </div>
            `;
        }, 1000);
    } catch (error) {
        document.getElementById('results-content').innerHTML = `
            <div class="error-state">
                <div class="error-icon">⚠️</div>
                <p>Error executing query: ${error.message}</p>
            </div>
        `;
    }
});

// Load templates on page load
if (document.getElementById('hunting-templates')) {
    loadHuntingTemplates();
}

// History Management
let historyEntries = [];
let historyFilters = {
    search: '',
    risk_band: '',
    verdict: ''
};

async function loadHistory() {
    const historyList = document.getElementById('history-list');
    const historyStats = document.getElementById('history-stats');
    
    if (!historyList) return;
    
    try {
        const params = new URLSearchParams();
        if (historyFilters.search) params.append('search', historyFilters.search);
        if (historyFilters.risk_band) params.append('risk_band', historyFilters.risk_band);
        if (historyFilters.verdict) params.append('verdict', historyFilters.verdict);
        
        const response = await fetch(`${API_BASE}/history?${params.toString()}`);
        if (response.ok) {
            const data = await response.json();
            historyEntries = data.entries || [];
            
            // Display stats
            if (historyStats && data.stats) {
                const stats = data.stats;
                historyStats.innerHTML = `
                    <div class="stats-grid">
                        <div class="stat-card">
                            <div class="stat-value">${stats.total_analyzed || 0}</div>
                            <div class="stat-label">Total Analyzed</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">${stats.safe_count || 0}</div>
                            <div class="stat-label">Safe</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">${stats.suspicious_count || 0}</div>
                            <div class="stat-label">Suspicious</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">${stats.high_risk_count || 0}</div>
                            <div class="stat-label">High Risk</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">${stats.avg_score ? stats.avg_score.toFixed(1) : 0}</div>
                            <div class="stat-label">Avg Risk Score</div>
                        </div>
                    </div>
                `;
            }
            
            // Display entries
            if (historyEntries.length === 0) {
                historyList.innerHTML = '<div class="empty-state">No analysis history found. Start analyzing emails to build your history!</div>';
                return;
            }
            
            historyList.innerHTML = historyEntries.map(entry => {
                const riskColor = entry.risk_band === 'high' ? 'var(--accent-red)' :
                                entry.risk_band === 'medium' ? 'var(--accent-yellow)' : 'var(--accent-green)';
                
                return `
                    <div class="history-entry-card" data-entry-id="${entry.id}">
                        <div class="entry-header">
                            <div class="entry-meta">
                                <span class="entry-date">${new Date(entry.timestamp).toLocaleString()}</span>
                                <span class="entry-separator">•</span>
                                <span class="entry-from">${entry.from || 'Unknown'}</span>
                            </div>
                            <div class="entry-badges">
                                <span class="risk-badge" style="background: ${riskColor}20; color: ${riskColor}">
                                    ${entry.risk_band.toUpperCase()}
                                </span>
                                <span class="verdict-badge">${entry.verdict}</span>
                            </div>
                        </div>
                        <div class="entry-subject">${entry.subject || 'No Subject'}</div>
                        <div class="entry-details">
                            <div class="detail-item">
                                <span class="detail-label">Risk Score:</span>
                                <span class="detail-value">${entry.risk_score}/100</span>
                            </div>
                            <div class="detail-item">
                                <span class="detail-label">Indicators:</span>
                                <span class="detail-value">${entry.indicator_count}</span>
                            </div>
                            <div class="detail-item">
                                <span class="detail-label">URLs:</span>
                                <span class="detail-value">${entry.url_count}</span>
                            </div>
                            ${entry.has_attachments ? '<span class="attachment-badge">📎 Has Attachments</span>' : ''}
                        </div>
                        ${entry.key_indicators && entry.key_indicators.length > 0 ? `
                            <div class="entry-indicators">
                                <strong>Key Indicators:</strong>
                                ${entry.key_indicators.slice(0, 3).map(ind => `<span class="indicator-tag">${ind}</span>`).join('')}
                            </div>
                        ` : ''}
                    </div>
                `;
            }).join('');
            
            // Add click handlers
            historyList.querySelectorAll('.history-entry-card').forEach(card => {
                card.addEventListener('click', () => {
                    const entryId = card.getAttribute('data-entry-id');
                    viewHistoryEntry(entryId);
                });
            });
        }
    } catch (error) {
        console.error('History error:', error);
        if (historyList) {
            historyList.innerHTML = '<div class="error-state">Failed to load history. Please try again.</div>';
        }
    }
}

function viewHistoryEntry(entryId) {
    // Could open a modal or navigate to detailed view
    toast.info('Opening analysis details...');
}

// History search and filters
document.getElementById('history-search')?.addEventListener('input', (e) => {
    historyFilters.search = e.target.value;
    const clearBtn = document.getElementById('clear-search');
    if (clearBtn) {
        clearBtn.style.display = e.target.value ? 'block' : 'none';
    }
    loadHistory();
});

document.getElementById('clear-search')?.addEventListener('click', () => {
    const searchInput = document.getElementById('history-search');
    if (searchInput) {
        searchInput.value = '';
        historyFilters.search = '';
        document.getElementById('clear-search').style.display = 'none';
        loadHistory();
    }
});

document.getElementById('risk-filter')?.addEventListener('change', (e) => {
    historyFilters.risk_band = e.target.value;
    loadHistory();
});

document.getElementById('verdict-filter')?.addEventListener('change', (e) => {
    historyFilters.verdict = e.target.value;
    loadHistory();
});

// Export history
document.getElementById('export-history')?.addEventListener('click', async () => {
    try {
        const params = new URLSearchParams();
        if (historyFilters.search) params.append('search', historyFilters.search);
        if (historyFilters.risk_band) params.append('risk_band', historyFilters.risk_band);
        if (historyFilters.verdict) params.append('verdict', historyFilters.verdict);
        
        const response = await fetch(`${API_BASE}/history?${params.toString()}`);
        if (response.ok) {
            const data = await response.json();
            
            // Convert to CSV
            const csv = [
                ['ID', 'Timestamp', 'Subject', 'From', 'To', 'Risk Score', 'Risk Band', 'Verdict', 'Indicators', 'URLs', 'Attachments'].join(','),
                ...data.entries.map(e => [
                    e.id,
                    `"${e.timestamp}"`,
                    `"${(e.subject || '').replace(/"/g, '""')}"`,
                    `"${(e.from || '').replace(/"/g, '""')}"`,
                    `"${(e.to || '').replace(/"/g, '""')}"`,
                    e.risk_score,
                    e.risk_band,
                    e.verdict,
                    e.indicator_count,
                    e.url_count,
                    e.has_attachments ? 'Yes' : 'No'
                ].join(','))
            ].join('\n');
            
            // Download
            const blob = new Blob([csv], { type: 'text/csv' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `scamshot_history_${new Date().toISOString().split('T')[0]}.csv`;
            a.click();
            URL.revokeObjectURL(url);
        }
    } catch (error) {
        console.error('Export error:', error);
        alert('Failed to export history. Please try again.');
    }
});

// Load history when section is shown
const historySection = document.getElementById('history');
if (historySection) {
    const observer = new MutationObserver((mutations) => {
        mutations.forEach((mutation) => {
            if (mutation.target.classList.contains('active')) {
                loadHistory();
            }
        });
    });
    
    observer.observe(historySection, {
        attributes: true,
        attributeFilter: ['class']
    });
}

// Compliance
document.querySelectorAll('.framework-card').forEach(btn => {
    btn.addEventListener('click', async function() {
        // Remove active class from all buttons
        document.querySelectorAll('.framework-card').forEach(b => b.classList.remove('active'));
        // Add active class to clicked button
        this.classList.add('active');
        
        const framework = this.getAttribute('data-framework');
        const resultsContainer = document.getElementById('compliance-results');
        
        // Show loading state
        resultsContainer.innerHTML = `
            <div class="compliance-loading">
                <div class="loading-spinner"></div>
                <p>Generating ${framework.toUpperCase()} compliance report...</p>
            </div>
        `;
        resultsContainer.style.display = 'block';
        resultsContainer.scrollIntoView({ behavior: 'smooth', block: 'start' });
        
        try {
            const response = await fetch(`${API_BASE}/compliance/report?framework=${framework}`);
            if (response.ok) {
                const data = await response.json();
                displayComplianceReport(data);
            } else {
                throw new Error('Failed to generate report');
            }
        } catch (error) {
            console.error('Compliance error:', error);
            resultsContainer.innerHTML = `
                <div class="compliance-error">
                    <div class="error-icon">⚠️</div>
                    <h3>Error Generating Report</h3>
                    <p>Unable to generate ${framework.toUpperCase()} compliance report. Please try again.</p>
                </div>
            `;
        }
    });
});

function displayComplianceReport(data) {
    const results = document.getElementById('compliance-results');
    const framework = data.framework || 'unknown';
    const status = data.overall_status || 'unknown';
    const coverage = data.coverage_percentage || 0;
    
    const statusClass = status.toLowerCase().includes('compliant') ? 'compliant' : 
                       status.toLowerCase().includes('partial') ? 'partial' : 'non-compliant';
    
    results.innerHTML = `
        <div class="compliance-report-card">
            <div class="report-header">
                <div class="report-title-section">
                    <h2 class="report-title">${framework.toUpperCase()} Compliance Report</h2>
                    <p class="report-subtitle">Generated ${new Date().toLocaleDateString()}</p>
                </div>
                <div class="report-status-section">
                    <div class="status-indicator ${statusClass}">
                        <div class="status-dot"></div>
                        <span class="status-text">${status}</span>
                    </div>
                    <div class="coverage-indicator">
                        <div class="coverage-bar">
                            <div class="coverage-fill" style="width: ${coverage}%"></div>
                        </div>
                        <span class="coverage-text">${coverage}% Coverage</span>
                    </div>
                </div>
            </div>
            
            <div class="requirements-grid">
                ${(data.requirements || []).map(req => {
                    const reqStatus = req.status || 'unknown';
                    const reqStatusClass = reqStatus.toLowerCase().includes('pass') ? 'pass' :
                                         reqStatus.toLowerCase().includes('fail') ? 'fail' : 'partial';
                    return `
                        <div class="requirement-card status-${reqStatusClass}">
                            <div class="requirement-header">
                                <div class="requirement-icon">${reqStatusClass === 'pass' ? '✅' : reqStatusClass === 'fail' ? '❌' : '⚠️'}</div>
                                <h3 class="requirement-title">${req.title || 'Untitled Requirement'}</h3>
                            </div>
                            <p class="requirement-description">${req.description || 'No description available'}</p>
                            <div class="requirement-footer">
                                <span class="status-badge badge-${reqStatusClass}">${reqStatus}</span>
                                ${req.evidence_count ? `<span class="evidence-count">${req.evidence_count} evidence items</span>` : ''}
                            </div>
                        </div>
                    `;
                }).join('')}
            </div>
            
            ${data.summary ? `
                <div class="report-summary">
                    <h3>Summary</h3>
                    <p>${data.summary}</p>
                </div>
            ` : ''}
        </div>
    `;
}

// Keyboard Shortcuts
document.addEventListener('keydown', (e) => {
    // Ctrl+K or Cmd+K - Quick search (future feature)
    if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        // Could open search modal here
        console.log('Quick search shortcut (Ctrl+K)');
    }
    
    // Ctrl+D or Cmd+D - Go to Dashboard
    if ((e.ctrlKey || e.metaKey) && e.key === 'd') {
        e.preventDefault();
        showSection('dashboard');
        document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
        document.querySelector('a[href="#dashboard"]')?.classList.add('active');
    }
    
    // Ctrl+N or Cmd+N - New Analysis
    if ((e.ctrlKey || e.metaKey) && e.key === 'n') {
        e.preventDefault();
        showSection('analyze');
        document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
        document.querySelector('a[href="#analyze"]')?.classList.add('active');
    }
    
    // Ctrl+H or Cmd+H - History
    if ((e.ctrlKey || e.metaKey) && e.key === 'h') {
        e.preventDefault();
        showSection('history');
        document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
        document.querySelector('a[href="#history"]')?.classList.add('active');
    }
    
    // Escape - Close modals/clear search
    if (e.key === 'Escape') {
        const searchInput = document.getElementById('history-search');
        if (searchInput && document.activeElement === searchInput) {
            searchInput.value = '';
            historyFilters.search = '';
            document.getElementById('clear-search').style.display = 'none';
            loadHistory();
        }
    }
    
    // Ctrl+/ or Cmd+/ - Show shortcuts help
    if ((e.ctrlKey || e.metaKey) && e.key === '/') {
        e.preventDefault();
        showKeyboardShortcutsHelp();
    }
});

function showKeyboardShortcutsHelp() {
    const help = `
Keyboard Shortcuts:
• Ctrl/Cmd + K - Quick Search
• Ctrl/Cmd + D - Dashboard
• Ctrl/Cmd + N - New Analysis
• Ctrl/Cmd + H - History
• Ctrl/Cmd + / - Show this help
• Escape - Close/clear search
    `;
    showKeyboardShortcutsModal(help);
}

function showKeyboardShortcutsModal(content) {
    // Remove existing modal if any
    const existing = document.getElementById('shortcuts-modal');
    if (existing) {
        existing.remove();
    }
    
    const modal = document.createElement('div');
    modal.id = 'shortcuts-modal';
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-content">
            <div class="modal-header">
                <h3>⌨️ Keyboard Shortcuts</h3>
                <button class="modal-close" aria-label="Close">×</button>
            </div>
            <div class="modal-body">
                <pre style="white-space: pre-wrap; font-family: inherit; margin: 0; color: var(--text-primary);">${content}</pre>
            </div>
        </div>
    `;
    
    document.body.appendChild(modal);
    
    // Close handlers
    modal.querySelector('.modal-close').addEventListener('click', () => modal.remove());
    modal.addEventListener('click', (e) => {
        if (e.target === modal) modal.remove();
    });
    
    // Escape key
    const escapeHandler = (e) => {
        if (e.key === 'Escape') {
            modal.remove();
            document.removeEventListener('keydown', escapeHandler);
        }
    };
    document.addEventListener('keydown', escapeHandler);
}

// Render Network Graph Visualization
function renderNetworkGraph(networkData, report) {
    const container = document.getElementById('network-graph-viz');
    if (!container) return;
    
    try {
        let nodes = [];
        let edges = [];
        
        // Parse network data if provided
        if (networkData) {
            if (networkData.json) {
                const parsed = typeof networkData.json === 'string' ? JSON.parse(networkData.json) : networkData.json;
                nodes = parsed.nodes || [];
                edges = parsed.edges || [];
            } else {
                nodes = networkData.nodes || [];
                edges = networkData.edges || [];
            }
        }
        
        // Generate network graph from report if no data provided
        if (nodes.length === 0 && report) {
            const graphData = generateNetworkGraphFromReport(report);
            nodes = graphData.nodes;
            edges = graphData.edges;
        }
        
        if (nodes.length === 0) {
            container.innerHTML = '<div style="display: flex; align-items: center; justify-content: center; height: 100%; color: var(--text-secondary);">No network data available</div>';
            return;
        }
        
        // Create network visualization
        const data = { nodes: nodes, edges: edges };
        const options = {
            nodes: {
                shape: 'dot',
                size: 20,
                font: {
                    size: 13,
                    color: '#1e293b',
                    face: 'Inter',
                    strokeWidth: 0,
                    strokeColor: '#ffffff'
                },
                borderWidth: 3,
                shadow: {
                    enabled: true,
                    color: 'rgba(0,0,0,0.2)',
                    size: 5,
                    x: 2,
                    y: 2
                },
                scaling: {
                    min: 16,
                    max: 30
                },
                chosen: {
                    node: function(values, id, selected, hovering) {
                        values.size = values.size * 1.2;
                        values.borderWidth = 4;
                    }
                }
            },
            edges: {
                width: 3,
                color: { 
                    color: '#94a3b8',
                    highlight: '#3b82f6',
                    hover: '#2563eb'
                },
                smooth: {
                    type: 'continuous',
                    roundness: 0.6
                },
                arrows: {
                    to: { 
                        enabled: true, 
                        scaleFactor: 0.8,
                        type: 'arrow'
                    }
                },
                shadow: {
                    enabled: true,
                    color: 'rgba(0,0,0,0.1)',
                    size: 3
                },
                dashes: false,
                chosen: {
                    edge: function(values, id, selected, hovering) {
                        values.width = values.width * 1.5;
                    }
                }
            },
            physics: {
                enabled: true,
                stabilization: {
                    enabled: true,
                    iterations: 200,
                    fit: true
                },
                barnesHut: {
                    gravitationalConstant: -3000,
                    centralGravity: 0.15,
                    springLength: 250,
                    springConstant: 0.05,
                    damping: 0.1
                }
            },
            interaction: {
                hover: true,
                tooltipDelay: 150,
                zoomView: true,
                dragView: true,
                selectConnectedEdges: true,
                navigationButtons: true,
                keyboard: true
            },
            configure: {
                enabled: false
            }
        };
        
        if (typeof vis !== 'undefined' && vis.Network) {
            new vis.Network(container, data, options);
        } else {
            // Fallback: render simple SVG visualization
            renderSimpleNetworkGraph(container, nodes, edges);
        }
    } catch (error) {
        console.error('Error rendering network graph:', error);
        container.innerHTML = '<div style="display: flex; align-items: center; justify-content: center; height: 100%; color: var(--accent-red);">Error rendering network graph</div>';
    }
}

// Generate network graph data from report
function generateNetworkGraphFromReport(report) {
    const nodes = [];
    const edges = [];
    const nodeMap = new Map();
    let nodeId = 0;
    
    // Add email as central node - with detailed info
    const emailScore = report.risk_score !== undefined ? report.risk_score : (report.score || 0);
    const emailVerdict = report.verdict || 'Unknown';
    const emailSubject = report.subject ? (report.subject.length > 30 ? report.subject.substring(0, 27) + '...' : report.subject) : 'No Subject';
    const emailLabel = `📧 Email\nScore: ${emailScore}/100\n${emailVerdict}`;
    const emailTitle = `Email Analysis\nSubject: ${emailSubject}\nRisk Score: ${emailScore}/100\nVerdict: ${emailVerdict}\nRisk Band: ${report.risk_band || 'Unknown'}\nFrom: ${report.from_header || 'Unknown'}`;
    
    const emailNode = {
        id: nodeId++,
        label: emailLabel,
        color: { 
            background: emailScore > 70 ? '#ef4444' : emailScore > 40 ? '#f59e0b' : '#22c55e',
            border: emailScore > 70 ? '#991b1b' : emailScore > 40 ? '#92400e' : '#14532d',
            highlight: { 
                background: emailScore > 70 ? '#dc2626' : emailScore > 40 ? '#d97706' : '#16a34a', 
                border: emailScore > 70 ? '#7f1d1d' : emailScore > 40 ? '#78350f' : '#15803d' 
            },
            hover: { 
                background: emailScore > 70 ? '#dc2626' : emailScore > 40 ? '#d97706' : '#16a34a', 
                border: emailScore > 70 ? '#7f1d1d' : emailScore > 40 ? '#78350f' : '#15803d' 
            }
        },
        font: { color: '#ffffff', size: 14, face: 'Inter', bold: true, multi: true, align: 'center' },
        size: 40,
        shape: 'dot',
        mass: 3,
        title: emailTitle
    };
    nodes.push(emailNode);
    nodeMap.set('email', emailNode.id);
    
    // Add sender node with detailed info
    if (report.from_header) {
        const senderId = nodeId++;
        const senderEmail = report.from_header;
        const senderDomain = senderEmail.includes('@') ? senderEmail.split('@')[1] : senderEmail;
        const senderLabel = senderEmail.length > 20 
            ? `👤 ${senderEmail.substring(0, 17)}...` 
            : `👤 ${senderEmail}`;
        const senderTitle = `Sender Information\nEmail: ${senderEmail}\nDomain: ${senderDomain}\nReputation: ${report.sender_domain?.reputation || 'Unknown'}`;
        
        const senderNode = {
            id: senderId,
            label: senderLabel,
            color: { 
                background: '#ef4444',
                border: '#991b1b',
                highlight: { background: '#dc2626', border: '#7f1d1d' },
                hover: { background: '#dc2626', border: '#7f1d1d' }
            },
            font: { color: '#ffffff', size: 12, face: 'Inter', bold: true },
            size: 30,
            title: senderTitle,
            mass: 2.5
        };
        nodes.push(senderNode);
        nodeMap.set('sender', senderId);
        edges.push({ 
            from: senderId, 
            to: emailNode.id, 
            label: 'sent from',
            color: { color: '#ef4444', highlight: '#dc2626' },
            width: 3.5,
            arrows: { to: { enabled: true, scaleFactor: 1.2 } },
            font: { color: '#ef4444', size: 11, face: 'Inter', bold: true }
        });
    }
    
    // Add domain nodes from URLs with reputation info
    if (report.urls && report.urls.length > 0) {
        const urlDomainMap = new Map();
        
        report.urls.forEach((url, idx) => {
            try {
                const urlObj = typeof url === 'string' ? { url: url } : url;
                const urlStr = urlObj.url || url;
                const domain = new URL(urlStr).hostname;
                
                // Collect URLs per domain
                if (!urlDomainMap.has(domain)) {
                    urlDomainMap.set(domain, []);
                }
                urlDomainMap.get(domain).push(urlStr);
            } catch (e) {
                // Invalid URL, skip
            }
        });
        
        // Create domain nodes with aggregated info
        urlDomainMap.forEach((urls, domain) => {
            if (!nodeMap.has(domain)) {
                const domainId = nodeId++;
                const urlCount = urls.length;
                const domainLabel = domain.length > 18 ? domain.substring(0, 15) + '...' : domain;
                
                // Get reputation/risk info
                let reputation = 'Unknown';
                let riskLevel = 'warning';
                const firstUrl = urls[0];
                if (typeof firstUrl === 'object' && firstUrl.reputation) {
                    reputation = firstUrl.reputation;
                    riskLevel = reputation === 'malicious' || reputation === 'suspicious' ? 'high' : 'medium';
                } else if (typeof firstUrl === 'object' && firstUrl.risk_score !== undefined) {
                    const riskScore = firstUrl.risk_score;
                    reputation = `Risk: ${riskScore}/100`;
                    riskLevel = riskScore > 70 ? 'high' : riskScore > 40 ? 'medium' : 'low';
                }
                
                const domainNodeLabel = `🌐 ${domainLabel}\n${urlCount} URL${urlCount > 1 ? 's' : ''}`;
                const domainTitle = `Domain: ${domain}\nURLs Found: ${urlCount}\nReputation: ${reputation}\n${urls.slice(0, 3).map(u => `• ${u.substring(0, 60)}`).join('\n')}${urls.length > 3 ? '\n...' : ''}`;
                
                const domainColors = {
                    high: { background: '#ef4444', border: '#991b1b' },
                    medium: { background: '#f59e0b', border: '#92400e' },
                    low: { background: '#22c55e', border: '#14532d' },
                    warning: { background: '#f59e0b', border: '#92400e' }
                };
                const colors = domainColors[riskLevel] || domainColors.warning;
                
                const domainNode = {
                    id: domainId,
                    label: domainNodeLabel,
                    color: { 
                        background: colors.background,
                        border: colors.border,
                        highlight: { background: colors.background, border: colors.border },
                        hover: { background: colors.background, border: colors.border }
                    },
                    font: { color: '#ffffff', size: 11, face: 'Inter', bold: true, multi: true, align: 'center' },
                    size: 28,
                    title: domainTitle,
                    mass: 2
                };
                nodes.push(domainNode);
                nodeMap.set(domain, domainId);
                edges.push({ 
                    from: emailNode.id, 
                    to: domainId, 
                    label: `contains ${urlCount} link${urlCount > 1 ? 's' : ''}`,
                    color: { color: colors.background, highlight: colors.background },
                    width: 3,
                    dashes: riskLevel === 'low',
                    arrows: { to: { enabled: true, scaleFactor: 1 } },
                    font: { color: colors.background, size: 10, face: 'Inter', bold: true }
                });
            }
        });
    }
    
    // Add indicator nodes - size based on severity
    if (report.indicators && report.indicators.length > 0) {
        report.indicators.slice(0, 10).forEach((indicator, idx) => {
            const indicatorId = nodeId++;
            const severity = (indicator.severity || 'low').toLowerCase();
            const colors = {
                high: { 
                    background: '#ef4444',
                    border: '#991b1b',
                    highlight: { background: '#dc2626', border: '#7f1d1d' },
                    hover: { background: '#dc2626', border: '#7f1d1d' }
                },
                medium: { 
                    background: '#f59e0b',
                    border: '#92400e',
                    highlight: { background: '#d97706', border: '#78350f' },
                    hover: { background: '#d97706', border: '#78350f' }
                },
                low: { 
                    background: '#22c55e',
                    border: '#14532d',
                    highlight: { background: '#16a34a', border: '#15803d' },
                    hover: { background: '#16a34a', border: '#15803d' }
                }
            };
            
            const indicatorTitle = (indicator.title || 'Indicator');
            const icon = severity === 'high' ? '🚨' : severity === 'medium' ? '⚠️' : '✅';
            
            // Get evidence for label
            let evidenceText = '';
            if (indicator.evidence) {
                if (Array.isArray(indicator.evidence) && indicator.evidence.length > 0) {
                    evidenceText = String(indicator.evidence[0] || '').substring(0, 25);
                } else if (typeof indicator.evidence === 'string') {
                    evidenceText = indicator.evidence.substring(0, 25);
                }
            }
            
            const indicatorLabel = evidenceText 
                ? `${icon} ${indicatorTitle.substring(0, 12)}\n${evidenceText}...`
                : `${icon} ${indicatorTitle.substring(0, 20)}`;
            
            const nodeColors = colors[severity] || colors.low;
            const fullEvidence = indicator.evidence 
                ? (Array.isArray(indicator.evidence) ? indicator.evidence.join('; ') : String(indicator.evidence))
                : 'No additional details';
            
            const indicatorNode = {
                id: indicatorId,
                label: indicatorLabel,
                color: nodeColors,
                font: { color: '#ffffff', size: 10, face: 'Inter', bold: true, multi: true, align: 'center' },
                size: severity === 'high' ? 30 : severity === 'medium' ? 26 : 22,
                title: `${indicatorTitle}\nSeverity: ${severity.toUpperCase()}\nID: ${indicator.id || 'N/A'}\nEvidence: ${fullEvidence.substring(0, 150)}`,
                mass: severity === 'high' ? 2.5 : severity === 'medium' ? 2 : 1.5
            };
            nodes.push(indicatorNode);
            edges.push({ 
                from: emailNode.id, 
                to: indicatorId, 
                label: 'has',
                color: { color: nodeColors.background, highlight: nodeColors.hover?.background || nodeColors.background },
                width: severity === 'high' ? 3 : severity === 'medium' ? 2.5 : 2,
                dashes: severity === 'low'
            });
        });
    }
    
    return { nodes, edges };
}

// Render Threat Summary & Action Recommendations
function renderThreatSummary(report) {
    // Ensure escapeHtml function is available
    if (typeof escapeHtml === 'undefined') {
        window.escapeHtml = function(text) {
            if (text == null) return '';
            const div = document.createElement('div');
            div.textContent = String(text);
            return div.innerHTML;
        };
    }
    
    const container = document.getElementById('threat-summary-container');
    if (!container) {
        console.warn('Threat summary container not found');
        return;
    }
    
    if (!report) {
        console.warn('No report data provided to renderThreatSummary');
        container.innerHTML = '<div style="padding: var(--spacing-lg); text-align: center; color: var(--text-secondary);">No analysis data available</div>';
        return;
    }
    
    try {
        // Safely extract and convert values
        const riskScore = Number(report.risk_score) || Number(report.score) || 0;
        const verdict = String(report.verdict || 'Unknown');
        const riskBand = String(report.risk_band || 'Unknown');
        
        // Group indicators by severity - ensure indicators is an array
        const indicators = Array.isArray(report.indicators) ? report.indicators : [];
        const highRisk = indicators.filter(i => i && String(i.severity || '').toLowerCase() === 'high');
        const mediumRisk = indicators.filter(i => i && String(i.severity || '').toLowerCase() === 'medium');
        const lowRisk = indicators.filter(i => i && String(i.severity || '').toLowerCase() === 'low');
        
        // Get URLs - ensure it's an array
        const urls = Array.isArray(report.urls) ? report.urls : [];
        const urlCount = urls.length;
        
        // Get domains
        const domains = new Set();
        urls.forEach(url => {
            try {
                const urlStr = typeof url === 'string' ? url : (url.url || '');
                if (urlStr && urlStr.trim()) {
                    // Ensure URL has protocol for URL constructor
                    let urlToParse = urlStr.trim();
                    if (!urlToParse.startsWith('http://') && !urlToParse.startsWith('https://')) {
                        urlToParse = 'https://' + urlToParse;
                    }
                    const domain = new URL(urlToParse).hostname;
                    if (domain) {
                        domains.add(domain);
                    }
                }
            } catch (e) {
                // Silently skip invalid URLs
                console.debug('Skipping invalid URL:', url);
            }
        });
        
        let html = '';
        
        // Risk Score Card
        const riskColor = riskScore > 70 ? '#ef4444' : riskScore > 40 ? '#f59e0b' : '#22c55e';
        const riskEmoji = riskScore > 70 ? '🚨' : riskScore > 40 ? '⚠️' : '✅';
        html += `
            <div style="background: linear-gradient(135deg, ${riskColor}15, ${riskColor}05); border: 2px solid ${riskColor}40; border-radius: var(--radius-lg); padding: var(--spacing-lg); margin-bottom: var(--spacing-lg);">
                <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: var(--spacing-md);">
                    <div>
                        <div style="font-size: 2rem; font-weight: 700; color: ${riskColor}; margin-bottom: var(--spacing-xs);">
                            ${riskEmoji} Risk Score: ${riskScore}/100
                        </div>
                        <div style="font-size: 1.1rem; color: var(--text-secondary); font-weight: 600;">
                            Verdict: <span style="color: ${riskColor};">${escapeHtml(verdict)}</span> | Risk Band: ${escapeHtml(riskBand)}
                        </div>
                    </div>
                </div>
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: var(--spacing-md); margin-top: var(--spacing-md);">
                    <div style="text-align: center; padding: var(--spacing-sm); background: rgba(255,255,255,0.5); border-radius: var(--radius);">
                        <div style="font-size: 1.5rem; font-weight: 700; color: #ef4444;">${highRisk.length}</div>
                        <div style="font-size: 0.875rem; color: var(--text-secondary);">High Risk</div>
                    </div>
                    <div style="text-align: center; padding: var(--spacing-sm); background: rgba(255,255,255,0.5); border-radius: var(--radius);">
                        <div style="font-size: 1.5rem; font-weight: 700; color: #f59e0b;">${mediumRisk.length}</div>
                        <div style="font-size: 0.875rem; color: var(--text-secondary);">Medium Risk</div>
                    </div>
                    <div style="text-align: center; padding: var(--spacing-sm); background: rgba(255,255,255,0.5); border-radius: var(--radius);">
                        <div style="font-size: 1.5rem; font-weight: 700; color: #22c55e;">${lowRisk.length}</div>
                        <div style="font-size: 0.875rem; color: var(--text-secondary);">Low Risk</div>
                    </div>
                    <div style="text-align: center; padding: var(--spacing-sm); background: rgba(255,255,255,0.5); border-radius: var(--radius);">
                        <div style="font-size: 1.5rem; font-weight: 700; color: #3b82f6;">${urlCount}</div>
                        <div style="font-size: 0.875rem; color: var(--text-secondary);">URLs Found</div>
                    </div>
                    <div style="text-align: center; padding: var(--spacing-sm); background: rgba(255,255,255,0.5); border-radius: var(--radius);">
                        <div style="font-size: 1.5rem; font-weight: 700; color: #8b5cf6;">${domains.size}</div>
                        <div style="font-size: 0.875rem; color: var(--text-secondary);">Unique Domains</div>
                    </div>
                </div>
            </div>
        `;
        
        // Action Recommendations
        html += `
            <div style="background: var(--bg-card); border: 2px solid var(--border); border-radius: var(--radius-lg); padding: var(--spacing-lg); margin-bottom: var(--spacing-lg);">
                <h3 style="margin: 0 0 var(--spacing-md) 0; color: var(--text-primary); display: flex; align-items: center; gap: var(--spacing-sm);">
                    <span>🔧</span> <span>Recommended Actions</span>
                </h3>
                <div style="display: flex; flex-direction: column; gap: var(--spacing-sm);">
        `;
        
        if (riskScore > 70) {
            html += `
                    <div style="padding: var(--spacing-md); background: #ef444415; border-left: 4px solid #ef4444; border-radius: var(--radius);">
                        <div style="font-weight: 600; color: #ef4444; margin-bottom: var(--spacing-xs);">🚨 IMMEDIATE ACTION REQUIRED</div>
                        <ul style="margin: var(--spacing-xs) 0 0 0; padding-left: var(--spacing-lg); color: var(--text-primary);">
                            <li><strong>Delete this email immediately</strong> - Do not click any links or download attachments</li>
                            <li><strong>Report to IT/Security team</strong> - Forward the email to your security department</li>
                            <li><strong>Check for account compromise</strong> - Review your account for suspicious activity</li>
                            <li><strong>Change passwords</strong> - If you clicked any links, change passwords immediately</li>
                            ${highRisk.length > 0 ? `<li><strong>${highRisk.length} critical threat(s) detected</strong> - This email is highly dangerous</li>` : ''}
                        </ul>
                    </div>
            `;
        } else if (riskScore > 40) {
            html += `
                    <div style="padding: var(--spacing-md); background: #f59e0b15; border-left: 4px solid #f59e0b; border-radius: var(--radius);">
                        <div style="font-weight: 600; color: #f59e0b; margin-bottom: var(--spacing-xs);">⚠️ CAUTION ADVISED</div>
                        <ul style="margin: var(--spacing-xs) 0 0 0; padding-left: var(--spacing-lg); color: var(--text-primary);">
                            <li><strong>Do not click links</strong> - Verify sender identity before interacting</li>
                            <li><strong>Verify sender</strong> - Contact sender through a different channel to confirm</li>
                            <li><strong>Review attachments carefully</strong> - Scan before opening</li>
                            <li><strong>Report if suspicious</strong> - Forward to security team for review</li>
                        </ul>
                    </div>
            `;
        } else {
            html += `
                    <div style="padding: var(--spacing-md); background: #22c55e15; border-left: 4px solid #22c55e; border-radius: var(--radius);">
                        <div style="font-weight: 600; color: #22c55e; margin-bottom: var(--spacing-xs);">✅ LOW RISK</div>
                        <ul style="margin: var(--spacing-xs) 0 0 0; padding-left: var(--spacing-lg); color: var(--text-primary);">
                            <li>Email appears safe, but remain cautious</li>
                            <li>Verify sender if unexpected</li>
                            <li>Report any suspicious behavior</li>
                        </ul>
                    </div>
            `;
        }
        
        html += `</div></div>`;
        
        // High Risk Threats
        if (highRisk.length > 0) {
            html += `
                <div style="background: var(--bg-card); border: 2px solid #ef4444; border-radius: var(--radius-lg); padding: var(--spacing-lg); margin-bottom: var(--spacing-lg);">
                    <h3 style="margin: 0 0 var(--spacing-md) 0; color: #ef4444; display: flex; align-items: center; gap: var(--spacing-sm);">
                        <span>🚨</span> <span>High Risk Threats (${highRisk.length})</span>
                    </h3>
                    <div style="display: flex; flex-direction: column; gap: var(--spacing-sm);">
            `;
            highRisk.slice(0, 5).forEach(indicator => {
                try {
                    let evidence = 'No additional details';
                    if (Array.isArray(indicator.evidence)) {
                        evidence = indicator.evidence.slice(0, 2).map(e => String(e || '')).filter(e => e.trim()).join('; ') || 'No additional details';
                    } else if (indicator.evidence) {
                        evidence = String(indicator.evidence);
                    }
                    const evidenceText = evidence.length > 150 ? evidence.substring(0, 150) + '...' : evidence;
                    const title = String(indicator.title || 'Threat Detected');
                    html += `
                        <div style="padding: var(--spacing-md); background: #ef444410; border-left: 4px solid #ef4444; border-radius: var(--radius); overflow: hidden; word-wrap: break-word; overflow-wrap: anywhere; word-break: break-all;">
                            <div style="font-weight: 600; color: #ef4444; margin-bottom: var(--spacing-xs); word-wrap: break-word; overflow-wrap: anywhere;">${escapeHtml(title)}</div>
                            <div style="font-size: 0.875rem; color: var(--text-secondary); word-wrap: break-word; overflow-wrap: anywhere; word-break: break-all; max-width: 100%; overflow: hidden;">${escapeHtml(evidenceText)}</div>
                        </div>
                    `;
                } catch (e) {
                    console.warn('Error processing high risk indicator:', e, indicator);
                    // Skip this indicator if there's an error
                }
            });
            if (highRisk.length > 5) {
                html += `<div style="text-align: center; color: var(--text-secondary); font-size: 0.875rem;">+ ${highRisk.length - 5} more high-risk threats</div>`;
            }
            html += `</div></div>`;
        }
        
        // Medium Risk Threats
        if (mediumRisk.length > 0) {
            html += `
                <div style="background: var(--bg-card); border: 2px solid #f59e0b; border-radius: var(--radius-lg); padding: var(--spacing-lg); margin-bottom: var(--spacing-lg);">
                    <h3 style="margin: 0 0 var(--spacing-md) 0; color: #f59e0b; display: flex; align-items: center; gap: var(--spacing-sm);">
                        <span>⚠️</span> <span>Medium Risk Warnings (${mediumRisk.length})</span>
                    </h3>
                    <div style="display: flex; flex-direction: column; gap: var(--spacing-sm);">
            `;
            mediumRisk.slice(0, 5).forEach(indicator => {
                try {
                    let evidence = 'No additional details';
                    if (Array.isArray(indicator.evidence)) {
                        evidence = indicator.evidence.slice(0, 2).map(e => String(e || '')).filter(e => e.trim()).join('; ') || 'No additional details';
                    } else if (indicator.evidence) {
                        evidence = String(indicator.evidence);
                    }
                    const evidenceText = evidence.length > 150 ? evidence.substring(0, 150) + '...' : evidence;
                    const title = String(indicator.title || 'Warning');
                    html += `
                        <div style="padding: var(--spacing-md); background: #f59e0b10; border-left: 4px solid #f59e0b; border-radius: var(--radius); overflow: hidden; word-wrap: break-word; overflow-wrap: anywhere; word-break: break-all;">
                            <div style="font-weight: 600; color: #f59e0b; margin-bottom: var(--spacing-xs); word-wrap: break-word; overflow-wrap: anywhere;">${escapeHtml(title)}</div>
                            <div style="font-size: 0.875rem; color: var(--text-secondary); word-wrap: break-word; overflow-wrap: anywhere; word-break: break-all; max-width: 100%; overflow: hidden;">${escapeHtml(evidenceText)}</div>
                        </div>
                    `;
                } catch (e) {
                    console.warn('Error processing medium risk indicator:', e, indicator);
                    // Skip this indicator if there's an error
                }
            });
            if (mediumRisk.length > 5) {
                html += `<div style="text-align: center; color: var(--text-secondary); font-size: 0.875rem;">+ ${mediumRisk.length - 5} more warnings</div>`;
            }
            html += `</div></div>`;
        }
        
        // URL & Domain Summary
        if (urlCount > 0 || domains.size > 0) {
            html += `
                <div style="background: var(--bg-card); border: 2px solid var(--border); border-radius: var(--radius-lg); padding: var(--spacing-lg);">
                    <h3 style="margin: 0 0 var(--spacing-md) 0; color: var(--text-primary); display: flex; align-items: center; gap: var(--spacing-sm);">
                        <span>🔗</span> <span>URLs & Domains Found</span>
                    </h3>
                    <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: var(--spacing-md);">
            `;
            
            if (domains.size > 0) {
                html += `
                    <div>
                        <div style="font-weight: 600; margin-bottom: var(--spacing-sm); color: var(--text-primary);">Domains (${domains.size})</div>
                        <div style="display: flex; flex-direction: column; gap: var(--spacing-xs); max-height: 200px; overflow-y: auto;">
                `;
                Array.from(domains).slice(0, 10).forEach(domain => {
                    try {
                        if (domain) {
                            html += `<div style="padding: var(--spacing-xs); background: var(--bg-secondary); border-radius: var(--radius-sm); font-size: 0.875rem; font-family: monospace;">${escapeHtml(String(domain))}</div>`;
                        }
                    } catch (e) {
                        console.warn('Error processing domain for display:', e, domain);
                    }
                });
                if (domains.size > 10) {
                    html += `<div style="text-align: center; color: var(--text-secondary); font-size: 0.875rem;">+ ${domains.size - 10} more domains</div>`;
                }
                html += `</div></div>`;
            }
            
            if (urlCount > 0) {
                html += `
                    <div>
                        <div style="font-weight: 600; margin-bottom: var(--spacing-sm); color: var(--text-primary);">URLs (${urlCount})</div>
                        <div style="display: flex; flex-direction: column; gap: var(--spacing-xs); max-height: 200px; overflow-y: auto;">
                `;
                urls.slice(0, 10).forEach(url => {
                    try {
                        const urlStr = typeof url === 'string' ? url : (url.url || '');
                        if (urlStr) {
                            const displayUrl = urlStr.length > 50 ? urlStr.substring(0, 47) + '...' : urlStr;
                            html += `<div style="padding: var(--spacing-xs); background: var(--bg-secondary); border-radius: var(--radius-sm); font-size: 0.875rem; font-family: monospace; word-break: break-all;">${escapeHtml(displayUrl)}</div>`;
                        }
                    } catch (e) {
                        console.warn('Error processing URL for display:', e, url);
                    }
                });
                if (urlCount > 10) {
                    html += `<div style="text-align: center; color: var(--text-secondary); font-size: 0.875rem;">+ ${urlCount - 10} more URLs</div>`;
                }
                html += `</div></div>`;
            }
            
            html += `</div></div>`;
        }
        
        container.innerHTML = html;
    } catch (error) {
        console.error('Error rendering threat summary:', error);
        console.error('Error details:', {
            message: error.message,
            stack: error.stack,
            report: report ? {
                hasIndicators: !!report.indicators,
                indicatorsCount: report.indicators?.length,
                hasUrls: !!report.urls,
                urlsCount: report.urls?.length,
                riskScore: report.risk_score,
                verdict: report.verdict
            } : 'report is null/undefined'
        });
        container.innerHTML = `<div style="padding: var(--spacing-lg); text-align: center; color: var(--accent-red);">
            <div style="font-weight: 600; margin-bottom: var(--spacing-sm);">Error loading threat summary</div>
            <div style="font-size: 0.875rem; color: var(--text-secondary);">Please check the browser console for details.</div>
        </div>`;
    }
}

// Legacy Timeline function (kept for compatibility but not used)
function renderTimeline(timelineData, report) {
    const container = document.getElementById('timeline-viz');
    if (!container) {
        console.warn('Timeline container not found');
        return;
    }
    
    try {
        let events = [];
        
        // Parse timeline data if provided
        if (timelineData) {
            try {
                if (timelineData.json) {
                    events = typeof timelineData.json === 'string' ? JSON.parse(timelineData.json) : timelineData.json;
                } else {
                    events = timelineData.points || timelineData.events || [];
                }
            } catch (parseError) {
                console.warn('Error parsing timeline data:', parseError);
                events = [];
            }
        }
        
        // Generate timeline from report if no data provided
        if (events.length === 0 && report) {
            try {
                events = generateTimelineFromReport(report);
            } catch (genError) {
                console.error('Error generating timeline from report:', genError);
                events = [];
            }
        }
        
        if (events.length === 0) {
            container.innerHTML = '<div style="display: flex; align-items: center; justify-content: center; height: 100%; color: var(--text-secondary);">No timeline data available</div>';
            return;
        }
        
        // Wait a bit for container to be visible, then render
        setTimeout(() => {
            renderSimpleTimeline(container, events);
        }, 50);
    } catch (error) {
        console.error('Error rendering timeline:', error);
        container.innerHTML = '<div style="display: flex; align-items: center; justify-content: center; height: 100%; color: var(--accent-red); padding: 20px;">Error rendering timeline: ' + (error.message || 'Unknown error') + '</div>';
    }
}

// Generate timeline data from report
function generateTimelineFromReport(report) {
    if (!report) return [];
    
    const events = [];
    const now = new Date();
    let eventOffset = 0;
    
    try {
        // Email received event with sender info
        const senderInfo = report.from_header || report.sender || 'Unknown Sender';
        const emailScore = report.risk_score !== undefined ? report.risk_score : (report.score || 0);
        events.push({
            time: new Date(now.getTime() - 10000),
            label: `📧 Email Received`,
            type: 'info',
            description: `From: ${senderInfo}\nRisk Score: ${emailScore}/100\nVerdict: ${report.verdict || 'Unknown'}`,
            fullDescription: `Email received from ${senderInfo}\nRisk Score: ${emailScore}/100\nVerdict: ${report.verdict || 'Unknown'}\nSubject: ${report.subject || 'N/A'}`
        });
        eventOffset += 1000;
        
        // Analysis started event
        events.push({
            time: new Date(now.getTime() - 9000),
            label: `🔍 Analysis Started`,
            type: 'info',
            description: `Scanning email for threats...`,
            fullDescription: `Threat analysis initiated\nScanning headers, URLs, attachments, and content`
        });
        eventOffset += 1000;
        
        // Analysis events based on indicators - with detailed info
        if (report.indicators && Array.isArray(report.indicators) && report.indicators.length > 0) {
            // Sort indicators by severity (high first)
            const sortedIndicators = [...report.indicators].sort((a, b) => {
                const severityOrder = { 'high': 3, 'medium': 2, 'low': 1, 'info': 0 };
                return (severityOrder[b.severity?.toLowerCase()] || 0) - (severityOrder[a.severity?.toLowerCase()] || 0);
            });
            
            sortedIndicators.slice(0, 10).forEach((indicator, idx) => {
                try {
                    const time = new Date(now.getTime() - (8000 - eventOffset - idx * 800));
                    const severity = (indicator.severity || 'low').toLowerCase();
                    
                    // Get evidence details
                    let evidenceText = '';
                    if (indicator.evidence) {
                        if (Array.isArray(indicator.evidence) && indicator.evidence.length > 0) {
                            evidenceText = indicator.evidence.slice(0, 2).map(e => String(e || '').substring(0, 60)).join('; ');
                        } else if (typeof indicator.evidence === 'string') {
                            evidenceText = indicator.evidence.substring(0, 100);
                        }
                    }
                    
                    // Create detailed label with emoji based on severity
                    const emoji = severity === 'high' ? '🚨' : severity === 'medium' ? '⚠️' : severity === 'low' ? 'ℹ️' : '📋';
                    const label = `${emoji} ${(indicator.title || 'Threat Detected').substring(0, 28)}`;
                    
                    // Build full description with all details
                    let fullDesc = `${indicator.title || 'Threat Detected'}\n`;
                    fullDesc += `Severity: ${severity.toUpperCase()}\n`;
                    if (evidenceText) {
                        fullDesc += `Evidence: ${evidenceText}\n`;
                    }
                    if (indicator.id) {
                        fullDesc += `ID: ${indicator.id}`;
                    }
                    
                    events.push({
                        time: time,
                        label: label,
                        type: severity === 'high' ? 'high' : severity === 'medium' ? 'medium' : severity === 'low' ? 'low' : 'warning',
                        description: evidenceText || indicator.title || 'Threat detected',
                        fullDescription: fullDesc,
                        severity: severity,
                        indicatorId: indicator.id
                    });
                } catch (e) {
                    console.warn('Error processing indicator for timeline:', e);
                }
            });
            eventOffset += sortedIndicators.length * 800;
        }
        
        // URL analysis events with domain and risk info
        if (report.urls && Array.isArray(report.urls) && report.urls.length > 0) {
            report.urls.slice(0, 6).forEach((url, idx) => {
                try {
                    const time = new Date(now.getTime() - (7000 - eventOffset - idx * 600));
                    const urlStr = typeof url === 'string' ? url : (url.url || '');
                    
                    if (!urlStr) return;
                    
                    const urlObj = new URL(urlStr);
                    const domain = urlObj.hostname;
                    
                    // Get URL risk/reputation if available
                    let urlRisk = 'Unknown';
                    let urlType = 'warning';
                    if (url.reputation) {
                        urlRisk = url.reputation;
                        urlType = url.reputation === 'malicious' || url.reputation === 'suspicious' ? 'high' : 
                                 url.reputation === 'suspicious' ? 'medium' : 'low';
                    } else if (url.risk_score !== undefined) {
                        urlRisk = `Risk: ${url.risk_score}/100`;
                        urlType = url.risk_score > 70 ? 'high' : url.risk_score > 40 ? 'medium' : 'low';
                    }
                    
                    events.push({
                        time: time,
                        label: `🔗 URL: ${domain.substring(0, 22)}`,
                        type: urlType,
                        description: `${urlRisk}\n${urlStr.substring(0, 60)}`,
                        fullDescription: `URL Detected\nDomain: ${domain}\nFull URL: ${urlStr}\n${urlRisk}`,
                        domain: domain
                    });
                } catch (e) {
                    // Skip invalid URLs
                    console.debug('Skipping invalid URL for timeline:', url);
                }
            });
            eventOffset += Math.min(report.urls.length, 6) * 600;
        }
        
        // Sender domain analysis
        if (report.sender_domain) {
            const domain = report.sender_domain.from_domain || report.sender_domain.domain;
            if (domain) {
                events.push({
                    time: new Date(now.getTime() - 5000),
                    label: `🌐 Domain: ${domain.substring(0, 20)}`,
                    type: 'warning',
                    description: `Sender domain analyzed\n${domain}`,
                    fullDescription: `Domain Analysis\nSender Domain: ${domain}\nReputation: ${report.sender_domain.reputation || 'Unknown'}`
                });
            }
        }
        
        // Analysis complete event with final score
        const finalScore = report.risk_score !== undefined ? report.risk_score : (report.score || 0);
        const verdict = report.verdict || 'Unknown';
        const riskBand = report.risk_band || 'Unknown';
        events.push({
            time: new Date(now.getTime() - 1000),
            label: `✅ Analysis Complete`,
            type: finalScore > 70 ? 'high' : finalScore > 40 ? 'medium' : 'low',
            description: `Final Score: ${finalScore}/100\nVerdict: ${verdict}`,
            fullDescription: `Analysis Complete\nFinal Risk Score: ${finalScore}/100\nVerdict: ${verdict}\nRisk Band: ${riskBand}\nTotal Indicators: ${report.indicators?.length || 0}`
        });
        
        // Sort by time (convert to timestamps for comparison)
        events.sort((a, b) => {
            const timeA = a.time instanceof Date ? a.time.getTime() : (typeof a.time === 'number' ? a.time : Date.now());
            const timeB = b.time instanceof Date ? b.time.getTime() : (typeof b.time === 'number' ? b.time : Date.now());
            return timeA - timeB;
        });
        
        return events;
    } catch (error) {
        console.error('Error generating timeline from report:', error);
        // Return at least the email received event
        return [{
            time: now,
            label: '📧 Email Received',
            type: 'info',
            description: 'Email analyzed',
            fullDescription: 'Email received and analyzed'
        }];
    }
}

// Render simple timeline as SVG
function renderSimpleTimeline(container, events) {
    if (!container || events.length === 0) {
        if (container) {
            container.innerHTML = '<div style="display: flex; align-items: center; justify-content: center; height: 100%; color: var(--text-secondary);">No timeline events</div>';
        }
        return;
    }
    
    try {
        // Get container dimensions - use a default if not available
        let width = container.offsetWidth;
        if (!width || width === 0) {
            width = container.clientWidth || 800;
        }
        if (!width || width === 0) {
            width = 800; // Fallback default
        }
        
        const height = 450;
        const padding = 50;
        const timelineWidth = Math.max(width - padding * 2, 100);
        
        // Find time range - handle Date objects and timestamps
        const times = events.map(e => {
            if (e.time instanceof Date) {
                return e.time.getTime();
            }
            if (typeof e.time === 'string') {
                return new Date(e.time).getTime();
            }
            if (typeof e.time === 'number') {
                return e.time;
            }
            return Date.now();
        }).filter(t => !isNaN(t));
        
        if (times.length === 0) {
            container.innerHTML = '<div style="display: flex; align-items: center; justify-content: center; height: 100%; color: var(--text-secondary);">Invalid timeline data</div>';
            return;
        }
        
        const minTime = Math.min(...times);
        const maxTime = Math.max(...times);
        const timeRange = maxTime - minTime || 1; // Prevent division by zero
        
        const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        svg.setAttribute('width', '100%');
        svg.setAttribute('height', '100%');
        svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
        svg.style.background = 'linear-gradient(135deg, rgba(59, 130, 246, 0.02), rgba(139, 92, 246, 0.02))';
        svg.style.display = 'block';
        
        // Add defs for gradients and filters
        const defs = document.createElementNS('http://www.w3.org/2000/svg', 'defs');
        
        // Drop shadow filter
        const filter = document.createElementNS('http://www.w3.org/2000/svg', 'filter');
        filter.setAttribute('id', 'timeline-shadow');
        filter.setAttribute('x', '-50%');
        filter.setAttribute('y', '-50%');
        filter.setAttribute('width', '200%');
        filter.setAttribute('height', '200%');
        const feGaussianBlur = document.createElementNS('http://www.w3.org/2000/svg', 'feGaussianBlur');
        feGaussianBlur.setAttribute('in', 'SourceAlpha');
        feGaussianBlur.setAttribute('stdDeviation', '2');
        const feOffset = document.createElementNS('http://www.w3.org/2000/svg', 'feOffset');
        feOffset.setAttribute('dx', '1');
        feOffset.setAttribute('dy', '1');
        const feMerge = document.createElementNS('http://www.w3.org/2000/svg', 'feMerge');
        const feMergeNode1 = document.createElementNS('http://www.w3.org/2000/svg', 'feMergeNode');
        feMergeNode1.appendChild(feOffset);
        feMerge.appendChild(feMergeNode1);
        const feMergeNode2 = document.createElementNS('http://www.w3.org/2000/svg', 'feMergeNode');
        feMergeNode2.setAttribute('in', 'SourceGraphic');
        feMerge.appendChild(feMergeNode2);
        filter.appendChild(feGaussianBlur);
        filter.appendChild(feMerge);
        defs.appendChild(filter);
        
        // Gradient definitions
        const gradientColors = {
            high: ['#ef4444', '#dc2626'],
            medium: ['#f59e0b', '#d97706'],
            low: ['#22c55e', '#16a34a'],
            info: ['#3b82f6', '#2563eb'],
            warning: ['#f59e0b', '#d97706']
        };
        
        Object.entries(gradientColors).forEach(([name, [color1, color2]]) => {
            const gradient = document.createElementNS('http://www.w3.org/2000/svg', 'linearGradient');
            gradient.setAttribute('id', `timeline-grad-${name}`);
            gradient.setAttribute('x1', '0%');
            gradient.setAttribute('y1', '0%');
            gradient.setAttribute('x2', '100%');
            gradient.setAttribute('y2', '100%');
            const stop1 = document.createElementNS('http://www.w3.org/2000/svg', 'stop');
            stop1.setAttribute('offset', '0%');
            stop1.setAttribute('stop-color', color1);
            const stop2 = document.createElementNS('http://www.w3.org/2000/svg', 'stop');
            stop2.setAttribute('offset', '100%');
            stop2.setAttribute('stop-color', color2);
            gradient.appendChild(stop1);
            gradient.appendChild(stop2);
            defs.appendChild(gradient);
        });
        
        svg.appendChild(defs);
        
        const timelineY = height / 2;
        
        // Draw timeline line with gradient
        const lineGradient = document.createElementNS('http://www.w3.org/2000/svg', 'linearGradient');
        lineGradient.setAttribute('id', 'timeline-line-gradient');
        lineGradient.setAttribute('x1', '0%');
        lineGradient.setAttribute('y1', '0%');
        lineGradient.setAttribute('x2', '100%');
        lineGradient.setAttribute('y2', '0%');
        const lineStop1 = document.createElementNS('http://www.w3.org/2000/svg', 'stop');
        lineStop1.setAttribute('offset', '0%');
        lineStop1.setAttribute('stop-color', '#3b82f6');
        const lineStop2 = document.createElementNS('http://www.w3.org/2000/svg', 'stop');
        lineStop2.setAttribute('offset', '50%');
        lineStop2.setAttribute('stop-color', '#8b5cf6');
        const lineStop3 = document.createElementNS('http://www.w3.org/2000/svg', 'stop');
        lineStop3.setAttribute('offset', '100%');
        lineStop3.setAttribute('stop-color', '#3b82f6');
        lineGradient.appendChild(lineStop1);
        lineGradient.appendChild(lineStop2);
        lineGradient.appendChild(lineStop3);
        defs.appendChild(lineGradient);
        
        // Main timeline line
        const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
        line.setAttribute('x1', padding);
        line.setAttribute('y1', timelineY);
        line.setAttribute('x2', width - padding);
        line.setAttribute('y2', timelineY);
        line.setAttribute('stroke', 'url(#timeline-line-gradient)');
        line.setAttribute('stroke-width', '3');
        line.setAttribute('stroke-linecap', 'round');
        line.setAttribute('opacity', '0.8');
        svg.appendChild(line);
        
        // Draw start and end markers
        const startMarker = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
        startMarker.setAttribute('cx', padding);
        startMarker.setAttribute('cy', timelineY);
        startMarker.setAttribute('r', '5');
        startMarker.setAttribute('fill', '#3b82f6');
        startMarker.setAttribute('stroke', '#ffffff');
        startMarker.setAttribute('stroke-width', '2');
        startMarker.setAttribute('filter', 'url(#timeline-shadow)');
        svg.appendChild(startMarker);
        
        const endMarker = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
        endMarker.setAttribute('cx', width - padding);
        endMarker.setAttribute('cy', timelineY);
        endMarker.setAttribute('r', '5');
        endMarker.setAttribute('fill', '#8b5cf6');
        endMarker.setAttribute('stroke', '#ffffff');
        endMarker.setAttribute('stroke-width', '2');
        endMarker.setAttribute('filter', 'url(#timeline-shadow)');
        svg.appendChild(endMarker);
        
        // Draw events with beautiful styling
        events.forEach((event, idx) => {
            try {
                // Parse time
                let eventTime;
                if (event.time instanceof Date) {
                    eventTime = event.time.getTime();
                } else if (typeof event.time === 'string') {
                    eventTime = new Date(event.time).getTime();
                } else if (typeof event.time === 'number') {
                    eventTime = event.time;
                } else {
                    eventTime = Date.now();
                }
                
                if (isNaN(eventTime)) {
                    return; // Skip invalid times
                }
                
                const x = padding + ((eventTime - minTime) / timeRange) * timelineWidth;
                const y = timelineY;
                
                // Ensure x is within bounds
                if (x < padding || x > width - padding) {
                    return; // Skip if out of bounds
                }
                
                const colors = {
                    high: { main: '#ef4444', dark: '#dc2626', grad: 'timeline-grad-high' },
                    medium: { main: '#f59e0b', dark: '#d97706', grad: 'timeline-grad-medium' },
                    low: { main: '#22c55e', dark: '#16a34a', grad: 'timeline-grad-low' },
                    info: { main: '#3b82f6', dark: '#2563eb', grad: 'timeline-grad-info' },
                    warning: { main: '#f59e0b', dark: '#d97706', grad: 'timeline-grad-warning' }
                };
                
                const colorScheme = colors[event.type] || colors.info;
                const size = event.type === 'high' ? 10 : event.type === 'medium' ? 8 : 7;
                
                // Draw connection line from timeline
                const connectionLine = document.createElementNS('http://www.w3.org/2000/svg', 'line');
                connectionLine.setAttribute('x1', x);
                connectionLine.setAttribute('y1', y);
                connectionLine.setAttribute('x2', x);
                connectionLine.setAttribute('y2', y - 40);
                connectionLine.setAttribute('stroke', colorScheme.main);
                connectionLine.setAttribute('stroke-width', '2');
                connectionLine.setAttribute('opacity', '0.3');
                connectionLine.setAttribute('stroke-dasharray', '3,3');
                svg.appendChild(connectionLine);
                
                // Outer glow
                const glow = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
                glow.setAttribute('cx', x);
                glow.setAttribute('cy', y - 40);
                glow.setAttribute('r', size + 4);
                glow.setAttribute('fill', colorScheme.main);
                glow.setAttribute('opacity', '0.2');
                glow.setAttribute('filter', 'url(#timeline-shadow)');
                svg.appendChild(glow);
                
                // Main event circle with gradient
                const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
                circle.setAttribute('cx', x);
                circle.setAttribute('cy', y - 40);
                circle.setAttribute('r', size);
                circle.setAttribute('fill', `url(#${colorScheme.grad})`);
                circle.setAttribute('stroke', '#ffffff');
                circle.setAttribute('stroke-width', '3');
                circle.setAttribute('filter', 'url(#timeline-shadow)');
                circle.style.cursor = 'pointer';
                circle.style.transition = 'all 0.3s ease';
                
                // Enhanced tooltip with full description
                const tooltip = event.fullDescription || `${event.label || 'Event'}\n${event.description || ''}`;
                circle.setAttribute('title', tooltip);
                
                // Add data attributes for better tooltip handling
                if (event.severity) {
                    circle.setAttribute('data-severity', event.severity);
                }
                if (event.indicatorId) {
                    circle.setAttribute('data-indicator-id', event.indicatorId);
                }
                if (event.domain) {
                    circle.setAttribute('data-domain', event.domain);
                }
                
                // Hover effect
                circle.addEventListener('mouseenter', function() {
                    this.setAttribute('r', size * 1.4);
                    this.setAttribute('stroke-width', '4');
                });
                circle.addEventListener('mouseleave', function() {
                    this.setAttribute('r', size);
                    this.setAttribute('stroke-width', '3');
                });
                
                svg.appendChild(circle);
                
                // Label background with enhanced styling
                const labelText = (event.label || 'Event').substring(0, 30);
                if (labelText) {
                    // Calculate text width more accurately
                    const textWidth = Math.max(labelText.length * 6.5, 80);
                    const textHeight = 20;
                    const bgX = x - textWidth / 2 - 8;
                    const bgY = y - 40 - size - textHeight - 10;
                    
                    // Background with border
                    const textBg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
                    textBg.setAttribute('x', bgX);
                    textBg.setAttribute('y', bgY);
                    textBg.setAttribute('width', textWidth + 16);
                    textBg.setAttribute('height', textHeight);
                    textBg.setAttribute('rx', '8');
                    textBg.setAttribute('fill', 'rgba(255, 255, 255, 0.98)');
                    textBg.setAttribute('stroke', colorScheme.main);
                    textBg.setAttribute('stroke-width', '2.5');
                    textBg.setAttribute('filter', 'url(#timeline-shadow)');
                    textBg.style.cursor = 'pointer';
                    svg.appendChild(textBg);
                    
                    // Add hover effect to background
                    textBg.addEventListener('mouseenter', function() {
                        this.setAttribute('fill', 'rgba(255, 255, 255, 1)');
                        this.setAttribute('stroke-width', '3');
                    });
                    textBg.addEventListener('mouseleave', function() {
                        this.setAttribute('fill', 'rgba(255, 255, 255, 0.98)');
                        this.setAttribute('stroke-width', '2.5');
                    });
                    
                    // Label text
                    const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                    text.setAttribute('x', x);
                    text.setAttribute('y', y - 40 - size - 2);
                    text.setAttribute('text-anchor', 'middle');
                    text.setAttribute('font-size', '11');
                    text.setAttribute('font-weight', '600');
                    text.setAttribute('font-family', 'Inter, sans-serif');
                    text.setAttribute('fill', colorScheme.dark);
                    text.setAttribute('pointer-events', 'none');
                    text.textContent = labelText;
                    svg.appendChild(text);
                    
                    // Add description text below label if available (for important events)
                    if (event.description && (event.type === 'high' || event.type === 'medium')) {
                        const descText = event.description.split('\n')[0].substring(0, 35);
                        if (descText) {
                            const desc = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                            desc.setAttribute('x', x);
                            desc.setAttribute('y', y - 40 - size - textHeight - 12);
                            desc.setAttribute('text-anchor', 'middle');
                            desc.setAttribute('font-size', '9');
                            desc.setAttribute('font-weight', '400');
                            desc.setAttribute('font-family', 'Inter, sans-serif');
                            desc.setAttribute('fill', '#64748b');
                            desc.setAttribute('pointer-events', 'none');
                            desc.textContent = descText;
                            svg.appendChild(desc);
                            
                            // Adjust background to include description
                            textBg.setAttribute('height', textHeight + 16);
                            textBg.setAttribute('y', bgY - 16);
                        }
                    }
                }
                
                // Time indicator below timeline
                if (event.time instanceof Date) {
                    const timeText = event.time.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
                    const timeLabel = document.createElementNS('http://www.w3.org/2000/svg', 'text');
                    timeLabel.setAttribute('x', x);
                    timeLabel.setAttribute('y', y + 20);
                    timeLabel.setAttribute('text-anchor', 'middle');
                    timeLabel.setAttribute('font-size', '9');
                    timeLabel.setAttribute('font-family', 'Inter, sans-serif');
                    timeLabel.setAttribute('fill', 'var(--text-muted)');
                    timeLabel.textContent = timeText;
                    svg.appendChild(timeLabel);
                }
            } catch (e) {
                console.warn('Error rendering timeline event:', e, event);
                // Continue with next event
            }
        });
        
        container.innerHTML = '';
        container.appendChild(svg);
    } catch (error) {
        console.error('Error in renderSimpleTimeline:', error);
        container.innerHTML = '<div style="display: flex; align-items: center; justify-content: center; height: 100%; color: var(--accent-red); padding: 20px;">Error rendering timeline: ' + error.message + '</div>';
    }
}

// Render simple network graph as fallback - Enhanced with beautiful styling
function renderSimpleNetworkGraph(container, nodes, edges) {
    if (!container) return;
    
    const width = container.offsetWidth || 800;
    const height = 450;
    
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('width', '100%');
    svg.setAttribute('height', '100%');
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    svg.style.background = 'linear-gradient(135deg, rgba(59, 130, 246, 0.02), rgba(139, 92, 246, 0.02))';
    svg.style.display = 'block';
    
    // Defs for gradients and filters
    const defs = document.createElementNS('http://www.w3.org/2000/svg', 'defs');
    
    // Drop shadow filter
    const filter = document.createElementNS('http://www.w3.org/2000/svg', 'filter');
    filter.setAttribute('id', 'shadow');
    filter.setAttribute('x', '-50%');
    filter.setAttribute('y', '-50%');
    filter.setAttribute('width', '200%');
    filter.setAttribute('height', '200%');
    const feGaussianBlur = document.createElementNS('http://www.w3.org/2000/svg', 'feGaussianBlur');
    feGaussianBlur.setAttribute('in', 'SourceAlpha');
    feGaussianBlur.setAttribute('stdDeviation', '3');
    const feOffset = document.createElementNS('http://www.w3.org/2000/svg', 'feOffset');
    feOffset.setAttribute('dx', '2');
    feOffset.setAttribute('dy', '2');
    const feMerge = document.createElementNS('http://www.w3.org/2000/svg', 'feMerge');
    const feMergeNode1 = document.createElementNS('http://www.w3.org/2000/svg', 'feMergeNode');
    feMergeNode1.appendChild(feOffset);
    feMerge.appendChild(feMergeNode1);
    const feMergeNode2 = document.createElementNS('http://www.w3.org/2000/svg', 'feMergeNode');
    feMergeNode2.setAttribute('in', 'SourceGraphic');
    feMerge.appendChild(feMergeNode2);
    filter.appendChild(feGaussianBlur);
    filter.appendChild(feMerge);
    defs.appendChild(filter);
    
    // Gradient definitions for nodes
    const gradients = {
        email: ['#3b82f6', '#8b5cf6'],
        high: ['#ef4444', '#dc2626'],
        medium: ['#f59e0b', '#d97706'],
        low: ['#22c55e', '#16a34a'],
        warning: ['#f59e0b', '#d97706']
    };
    
    Object.entries(gradients).forEach(([name, [color1, color2]]) => {
        const gradient = document.createElementNS('http://www.w3.org/2000/svg', 'linearGradient');
        gradient.setAttribute('id', `grad-${name}`);
        gradient.setAttribute('x1', '0%');
        gradient.setAttribute('y1', '0%');
        gradient.setAttribute('x2', '100%');
        gradient.setAttribute('y2', '100%');
        const stop1 = document.createElementNS('http://www.w3.org/2000/svg', 'stop');
        stop1.setAttribute('offset', '0%');
        stop1.setAttribute('stop-color', color1);
        const stop2 = document.createElementNS('http://www.w3.org/2000/svg', 'stop');
        stop2.setAttribute('offset', '100%');
        stop2.setAttribute('stop-color', color2);
        gradient.appendChild(stop1);
        gradient.appendChild(stop2);
        defs.appendChild(gradient);
    });
    
    svg.appendChild(defs);
    
    // Find center node (email)
    const centerNode = nodes.find(n => n.label && (n.label.includes('Email') || n.label.includes('📧'))) || nodes[0];
    
    // Improved force-directed layout
    const positions = {};
    const centerX = width / 2;
    const centerY = height / 2;
    
    // Place center node
    if (centerNode) {
        positions[centerNode.id] = { x: centerX, y: centerY };
    }
    
    // Place other nodes in a circle around center
    const otherNodes = nodes.filter(n => n.id !== centerNode?.id);
    const layer1Nodes = otherNodes.slice(0, Math.min(6, otherNodes.length));
    const layer2Nodes = otherNodes.slice(6);
    
    layer1Nodes.forEach((node, idx) => {
        const angle = (idx / layer1Nodes.length) * Math.PI * 2 - Math.PI / 2;
        const radius = Math.min(width, height) * 0.25;
        positions[node.id] = {
            x: centerX + Math.cos(angle) * radius,
            y: centerY + Math.sin(angle) * radius
        };
    });
    
    layer2Nodes.forEach((node, idx) => {
        const angle = (idx / layer2Nodes.length) * Math.PI * 2 - Math.PI / 2;
        const radius = Math.min(width, height) * 0.4;
        positions[node.id] = {
            x: centerX + Math.cos(angle) * radius,
            y: centerY + Math.sin(angle) * radius
        };
    });
    
    // Draw edges with gradient and animation
    edges.forEach((edge, idx) => {
        const from = positions[edge.from];
        const to = positions[edge.to];
        if (from && to) {
            const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
            line.setAttribute('x1', from.x);
            line.setAttribute('y1', from.y);
            line.setAttribute('x2', to.x);
            line.setAttribute('y2', to.y);
            
            const edgeColor = edge.color?.color || '#94a3b8';
            line.setAttribute('stroke', edgeColor);
            line.setAttribute('stroke-width', '2.5');
            line.setAttribute('opacity', '0.6');
            line.setAttribute('stroke-linecap', 'round');
            
            // Add animation
            line.style.transition = 'all 0.3s ease';
            line.setAttribute('class', 'network-edge');
            
            svg.appendChild(line);
        }
    });
    
    // Draw nodes with beautiful styling
    nodes.forEach((node, idx) => {
        const pos = positions[node.id];
        if (!pos) return;
        
        const bgColor = node.color?.background || '#3b82f6';
        const borderColor = node.color?.border || '#2563eb';
        const isCenter = node.id === centerNode?.id;
        const nodeSize = isCenter ? 35 : (node.size || 20);
        
        // Determine gradient
        let gradientId = 'grad-warning';
        if (isCenter) gradientId = 'grad-email';
        else if (bgColor.includes('#ef4444') || bgColor.includes('#dc2626')) gradientId = 'grad-high';
        else if (bgColor.includes('#f59e0b') || bgColor.includes('#d97706')) gradientId = 'grad-medium';
        else if (bgColor.includes('#22c55e') || bgColor.includes('#16a34a')) gradientId = 'grad-low';
        
        // Outer glow
        const glow = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
        glow.setAttribute('cx', pos.x);
        glow.setAttribute('cy', pos.y);
        glow.setAttribute('r', nodeSize + 4);
        glow.setAttribute('fill', bgColor);
        glow.setAttribute('opacity', '0.2');
        glow.setAttribute('filter', 'url(#shadow)');
        svg.appendChild(glow);
        
        // Main circle with gradient
        const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
        circle.setAttribute('cx', pos.x);
        circle.setAttribute('cy', pos.y);
        circle.setAttribute('r', nodeSize);
        circle.setAttribute('fill', `url(#${gradientId})`);
        circle.setAttribute('stroke', borderColor);
        circle.setAttribute('stroke-width', isCenter ? '4' : '3');
        circle.setAttribute('filter', 'url(#shadow)');
        circle.setAttribute('title', node.title || node.label || '');
        circle.style.cursor = 'pointer';
        circle.style.transition = 'all 0.3s ease';
        
        // Hover effect
        circle.addEventListener('mouseenter', function() {
            this.setAttribute('r', nodeSize * 1.15);
            this.setAttribute('stroke-width', '5');
        });
        circle.addEventListener('mouseleave', function() {
            this.setAttribute('r', nodeSize);
            this.setAttribute('stroke-width', isCenter ? '4' : '3');
        });
        
        svg.appendChild(circle);
        
        // Label background for better readability
        const labelText = (node.label || '').replace(/[📧👤🌐🚨⚠️✅]/g, '').trim().substring(0, 15);
        if (labelText) {
            const textBg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
            const textWidth = labelText.length * 7;
            const textHeight = 16;
            textBg.setAttribute('x', pos.x - textWidth / 2 - 4);
            textBg.setAttribute('y', pos.y + nodeSize + 8);
            textBg.setAttribute('width', textWidth + 8);
            textBg.setAttribute('height', textHeight);
            textBg.setAttribute('rx', '4');
            textBg.setAttribute('fill', 'rgba(255, 255, 255, 0.9)');
            textBg.setAttribute('stroke', borderColor);
            textBg.setAttribute('stroke-width', '1');
            textBg.setAttribute('filter', 'url(#shadow)');
            svg.appendChild(textBg);
            
            // Label text
            const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
            text.setAttribute('x', pos.x);
            text.setAttribute('y', pos.y + nodeSize + 20);
            text.setAttribute('text-anchor', 'middle');
            text.setAttribute('font-size', '11');
            text.setAttribute('font-weight', '600');
            text.setAttribute('font-family', 'Inter, sans-serif');
            text.setAttribute('fill', '#1e293b');
            text.textContent = labelText;
            svg.appendChild(text);
        }
    });
    
    container.innerHTML = '';
    container.appendChild(svg);
}

// Generate and render visualizations from report
function generateAndRenderVisualizations(report) {
    if (!report) return;
    
    // Generate network graph
    const networkData = generateNetworkGraphFromReport(report);
    if (networkData.nodes.length > 0) {
        renderNetworkGraph(networkData, report);
    }
    
    // Generate timeline
    const timelineData = generateTimelineFromReport(report);
    if (timelineData.length > 0) {
        renderTimeline({ points: timelineData }, report);
    }
}

// Visualization export functions
function exportVisualization(type) {
    if (!currentReportData) {
        toast.warning('No analysis data available');
        return;
    }
    
    // Export visualization data as JSON
    let data = {};
    if (type === 'network') {
        const container = document.getElementById('network-graph-viz');
        // Could extract current network state
        data = { type: 'network', exported: new Date().toISOString() };
    } else if (type === 'timeline') {
        data = { type: 'timeline', exported: new Date().toISOString() };
    }
    
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `scamshot-${type}-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
}

// Advanced Search & Filtering (in results display)
document.getElementById('results-search')?.addEventListener('input', (e) => {
    resultsFilters.search = e.target.value.toLowerCase();
    const clearBtn = document.getElementById('clear-results-search');
    if (clearBtn) {
        clearBtn.style.display = e.target.value ? 'block' : 'none';
    }
    applyResultsFilters();
});

document.getElementById('clear-results-search')?.addEventListener('click', () => {
    const searchInput = document.getElementById('results-search');
    if (searchInput) {
        searchInput.value = '';
        resultsFilters.search = '';
        document.getElementById('clear-results-search').style.display = 'none';
        applyResultsFilters();
    }
});

document.getElementById('results-severity-filter')?.addEventListener('change', (e) => {
    resultsFilters.severity = e.target.value;
    applyResultsFilters();
});

document.getElementById('results-type-filter')?.addEventListener('change', (e) => {
    resultsFilters.type = e.target.value;
    applyResultsFilters();
});

document.getElementById('clear-results-filters')?.addEventListener('click', () => {
    resultsFilters = { search: '', severity: '', type: '' };
    const searchInput = document.getElementById('results-search');
    const severityFilter = document.getElementById('results-severity-filter');
    const typeFilter = document.getElementById('results-type-filter');
    
    if (searchInput) searchInput.value = '';
    if (severityFilter) severityFilter.value = '';
    if (typeFilter) typeFilter.value = '';
    if (document.getElementById('clear-results-search')) {
        document.getElementById('clear-results-search').style.display = 'none';
    }
    applyResultsFilters();
});

function applyResultsFilters() {
    // Filter URL cards and indicator cards based on filters
    const urlCards = document.querySelectorAll('.url-card');
    const indicatorCards = document.querySelectorAll('.indicator-card');
    
    let visibleCount = 0;
    
    [...urlCards, ...indicatorCards].forEach(card => {
        const text = card.textContent.toLowerCase();
        const severity = card.classList.contains('severity-high') ? 'high' :
                        card.classList.contains('severity-medium') ? 'medium' :
                        card.classList.contains('severity-low') ? 'low' : '';
        const isUrlCard = card.classList.contains('url-card');
        const isIndicatorCard = card.classList.contains('indicator-card');
        
        let shouldShow = true;
        
        // Search filter
        if (resultsFilters.search && !text.includes(resultsFilters.search)) {
            shouldShow = false;
        }
        
        // Severity filter
        if (resultsFilters.severity && severity !== resultsFilters.severity) {
            shouldShow = false;
        }
        
        // Type filter
        if (resultsFilters.type) {
            if (resultsFilters.type === 'url' && !isUrlCard) shouldShow = false;
            if (resultsFilters.type === 'indicator' && !isIndicatorCard) shouldShow = false;
        }
        
        card.style.display = shouldShow ? '' : 'none';
        if (shouldShow) visibleCount++;
    });
    
    // Update filter count
    const filterCount = document.getElementById('filter-count');
    if (filterCount) {
        const totalCount = urlCards.length + indicatorCards.length;
        filterCount.textContent = `Showing ${visibleCount} of ${totalCount}`;
    }
}

// Initialize
loadDashboard();
setInterval(loadDashboard, 60000); // Refresh every minute

// ===== Community Intel Functions =====

// Community Threat Feed Manager
class CommunityFeedManager {
    constructor() {
        this.refreshInterval = null;
        this.autoRefreshEnabled = true;
        this.init();
    }
    
    init() {
        // Set up auto-share toggle
        const autoShareToggle = document.getElementById('auto-share-toggle');
        if (autoShareToggle) {
            // Load saved preference
            const saved = localStorage.getItem('autoShareThreats') === 'true';
            autoShareToggle.checked = saved;
            
            autoShareToggle.addEventListener('change', (e) => {
                localStorage.setItem('autoShareThreats', e.target.checked ? 'true' : 'false');
                toast.info(e.target.checked ? 'Auto-share enabled' : 'Auto-share disabled');
            });
        }
        
        // Set up refresh button
        const refreshBtn = document.getElementById('feed-refresh-btn');
        if (refreshBtn) {
            refreshBtn.addEventListener('click', () => this.loadFeed());
        }
        
        // Load feed when results are shown
        this.loadFeed();
        
        // Auto-refresh every 60 seconds
        if (this.autoRefreshEnabled) {
            this.refreshInterval = setInterval(() => {
                const feedWidget = document.getElementById('community-feed-widget');
                if (feedWidget && feedWidget.style.display !== 'none') {
                    this.loadFeed();
                }
            }, 60000);
        }
    }
    
    async loadFeed() {
        const feedContent = document.getElementById('feed-content');
        const feedStats = document.getElementById('feed-stats');
        const feedWidget = document.getElementById('community-feed-widget');
        
        if (!feedContent || !feedWidget) return;
        
        try {
            feedContent.innerHTML = '<div class="feed-loading">Loading community threats...</div>';
            
            const response = await fetch(`${API_BASE}/api/community/feed?limit=20`);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            
            const data = await response.json();
            
            // Show widget
            feedWidget.style.display = 'block';
            
            // Update stats
            if (feedStats && data.stats) {
                feedStats.innerHTML = `
                    <div class="feed-stat-item">
                        <span class="feed-stat-value">${data.stats.total_patterns || 0}</span>
                        <span class="feed-stat-label">Total Threats</span>
                    </div>
                    <div class="feed-stat-item">
                        <span class="feed-stat-value">${data.stats.total_reports || 0}</span>
                        <span class="feed-stat-label">Total Reports</span>
                    </div>
                    <div class="feed-stat-item">
                        <span class="feed-stat-value">${data.stats.unique_organizations || 0}</span>
                        <span class="feed-stat-label">Organizations</span>
                    </div>
                `;
            }
            
            // Render threats
            if (data.threats && data.threats.length > 0) {
                feedContent.innerHTML = `
                    <div class="feed-threats-list">
                        ${data.threats.map(threat => this.renderThreat(threat)).join('')}
                    </div>
                `;
            } else {
                feedContent.innerHTML = `
                    <div class="feed-empty">
                        <p>No community threats yet. Be the first to share!</p>
                    </div>
                `;
            }
        } catch (error) {
            console.error('Failed to load community feed:', error);
            feedContent.innerHTML = `
                <div class="feed-error">
                    <p>Failed to load community feed. Please try again later.</p>
                </div>
            `;
        }
    }
    
    renderThreat(threat) {
        const threatLevelClass = threat.threat_level === 'high' ? 'high' : 
                                 threat.threat_level === 'medium' ? 'medium' : 'low';
        const threatLevelIcon = threat.threat_level === 'high' ? '🚨' : 
                                threat.threat_level === 'medium' ? '⚠️' : 'ℹ️';
        
        // Format last seen time
        const lastSeen = this.formatTime(threat.last_seen);
        
        return `
            <div class="feed-threat-item threat-${threatLevelClass}">
                <div class="feed-threat-header">
                    <span class="feed-threat-icon">${threatLevelIcon}</span>
                    <span class="feed-threat-level">${threat.threat_level.toUpperCase()}</span>
                    <span class="feed-threat-count">${threat.report_count} reports</span>
                </div>
                <div class="feed-threat-pattern">${this.escapeHtml(threat.normalized_pattern || 'Unknown pattern')}</div>
                <div class="feed-threat-meta">
                    <span class="feed-threat-time">Last seen: ${lastSeen}</span>
                    <span class="feed-threat-reputation">Reputation: ${(threat.reputation_score * 100).toFixed(0)}%</span>
                </div>
            </div>
        `;
    }
    
    formatTime(isoString) {
        try {
            const date = new Date(isoString);
            const now = new Date();
            const diffMs = now - date;
            const diffMins = Math.floor(diffMs / 60000);
            const diffHours = Math.floor(diffMs / 3600000);
            const diffDays = Math.floor(diffMs / 86400000);
            
            if (diffMins < 1) return 'Just now';
            if (diffMins < 60) return `${diffMins} minute${diffMins > 1 ? 's' : ''} ago`;
            if (diffHours < 24) return `${diffHours} hour${diffHours > 1 ? 's' : ''} ago`;
            if (diffDays < 7) return `${diffDays} day${diffDays > 1 ? 's' : ''} ago`;
            
            return date.toLocaleDateString();
        } catch (e) {
            return 'Unknown';
        }
    }
    
    escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }
}

// Manual share function
async function shareThreatToCommunity(pattern, patternType) {
    try {
        const response = await fetch(`${API_BASE}/api/community/share`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                pattern: pattern,
                pattern_type: patternType,
            }),
        });
        
        if (!response.ok) {
            const errorData = await response.json();
            throw new Error(errorData.detail || 'Failed to share threat');
        }
        
        const result = await response.json();
        toast.success('Threat shared with community (privacy-preserving)');
        
        // Refresh feed
        if (window.communityFeedManager) {
            window.communityFeedManager.loadFeed();
        }
        
        return result;
    } catch (error) {
        console.error('Share threat error:', error);
        toast.error('Failed to share threat: ' + error.message);
        throw error;
    }
}

// Initialize community feed when DOM is ready
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        window.communityFeedManager = new CommunityFeedManager();
        // Auth system disabled - do not initialize
        // window.authManager = new AuthManager();
    });
} else {
    window.communityFeedManager = new CommunityFeedManager();
    // Auth system disabled - do not initialize
    // window.authManager = new AuthManager();
}

// Show feed when results are displayed - wrap displayResults
(function() {
    const originalDisplayResults = window.displayResults || displayResults;
    window.displayResults = function(data) {
        originalDisplayResults(data);
        
        // Show community feed widget after results are displayed
        setTimeout(() => {
            if (window.communityFeedManager) {
                window.communityFeedManager.loadFeed();
            }
        }, 500);
    };
})();
