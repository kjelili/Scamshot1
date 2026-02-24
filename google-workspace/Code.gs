/**
 * ScamShot Google Workspace Add-on
 * 
 * Analyzes Gmail messages for phishing and security threats.
 */

/**
 * Creates the add-on menu items.
 */
function onHomepage(e) {
  return {
    'homepage': {
      'universalActions': [{
        'openLink': 'https://your-domain.com',
        'text': 'Open ScamShot Dashboard'
      }],
      'title': 'ScamShot Email Security'
    }
  };
}

/**
 * Creates the contextual card for a Gmail message.
 */
function onGmailMessage(e) {
  const messageId = e.gmail.messageId;
  const accessToken = e.gmail.accessToken;
  
  // Get message details
  const message = GmailApp.getMessageById(messageId);
  const subject = message.getSubject();
  const from = message.getFrom();
  const rawContent = message.getRawContent();
  
  // Analyze message using ScamShot API
  const analysisResult = analyzeEmailWithScamShot(rawContent);
  
  // Build contextual card
  const card = createAnalysisCard(analysisResult, subject, from);
  
  return card;
}

/**
 * Analyzes email content using ScamShot API.
 */
function analyzeEmailWithScamShot(rawEmail) {
  try {
    const apiUrl = 'https://your-domain.com/analyze';
    const options = {
      'method': 'post',
      'contentType': 'application/json',
      'payload': JSON.stringify({
        'raw_email': rawEmail
      }),
      'muteHttpExceptions': true
    };
    
    const response = UrlFetchApp.fetch(apiUrl, options);
    const responseCode = response.getResponseCode();
    
    if (responseCode === 200) {
      return JSON.parse(response.getContentText());
    } else {
      return {
        'error': true,
        'message': 'Failed to analyze email',
        'status_code': responseCode
      };
    }
  } catch (error) {
    Logger.log('Error analyzing email: ' + error.toString());
    return {
      'error': true,
      'message': error.toString()
    };
  }
}

/**
 * Creates a card showing analysis results.
 */
function createAnalysisCard(analysisResult, subject, from) {
  if (analysisResult.error) {
    return {
      'sections': [{
        'header': 'Analysis Error',
        'widgets': [{
          'textParagraph': {
            'text': 'Unable to analyze email: ' + analysisResult.message
          }
        }]
      }]
    };
  }
  
  const report = analysisResult.report || analysisResult;
  const riskScore = report.risk_score || 0;
  const verdict = report.verdict || 'unknown';
  const riskBand = report.risk_band || 'unknown';
  const indicatorCount = report.indicators ? report.indicators.length : 0;
  
  // Determine risk color
  let riskColor = '#22c55e'; // green
  let riskIcon = '✅';
  if (riskScore >= 70) {
    riskColor = '#ef4444'; // red
    riskIcon = '🚨';
  } else if (riskScore >= 35) {
    riskColor = '#f59e0b'; // yellow
    riskIcon = '⚠️';
  }
  
  // Build widgets
  const widgets = [
    {
      'decoratedText': {
        'text': subject,
        'subtitle': 'From: ' + from,
        'startIcon': {
          'iconUrl': 'https://your-domain.com/add-in/icon.png'
        }
      }
    },
    {
      'divider': {}
    },
    {
      'decoratedText': {
        'text': riskIcon + ' Risk Score: ' + riskScore + '/100',
        'subtitle': verdict,
        'bottomLabel': riskBand.toUpperCase(),
        'startIcon': {
          'iconUrl': 'https://your-domain.com/add-in/icon.png',
          'imageType': 'CIRCLE'
        }
      }
    },
    {
      'decoratedText': {
        'text': 'Threat Indicators: ' + indicatorCount,
        'subtitle': 'Click to view details'
      }
    }
  ];
  
  // Add key indicators
  if (report.indicators && report.indicators.length > 0) {
    widgets.push({
      'divider': {}
    });
    
    const topIndicators = report.indicators.slice(0, 5);
    topIndicators.forEach(function(indicator) {
      widgets.push({
        'decoratedText': {
          'text': indicator.title || 'Unknown',
          'subtitle': 'Severity: ' + (indicator.severity || 'unknown')
        }
      });
    });
  }
  
  // Add action buttons
  const cardActions = [
    {
      'textButton': {
        'text': 'View Full Report',
        'onClick': {
          'openLink': {
            'url': 'https://your-domain.com/#report?id=' + report.id
          }
        }
      }
    }
  ];
  
  return {
    'sections': [{
      'header': 'Email Security Analysis',
      'widgets': widgets
    }],
    'cardActions': cardActions
  };
}

/**
 * Handles card clicks.
 */
function onGmailMessageCardClick(e) {
  const action = e.parameters.action;
  
  if (action === 'view_report') {
    return {
      'action': {
        'openLink': {
          'url': e.parameters.report_url
        }
      }
    };
  }
  
  return {
    'action': {
      'notification': {
        'text': 'Action not implemented'
      }
    }
  };
}
