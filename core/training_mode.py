"""
User Training Mode Module.

Interactive phishing education system that helps users learn to identify
phishing emails through challenges, quizzes, and explanations.
"""
from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Tuple


class DifficultyLevel(str, Enum):
    """Training difficulty levels."""
    BEGINNER = "beginner"
    INTERMEDIATE = "intermediate"
    ADVANCED = "advanced"
    EXPERT = "expert"


class ChallengeType(str, Enum):
    """Types of training challenges."""
    SPOT_THE_FLAGS = "spot_the_flags"
    REAL_OR_FAKE = "real_or_fake"
    FIND_THE_SENDER = "find_the_sender"
    URL_ANALYSIS = "url_analysis"
    HEADER_INSPECTION = "header_inspection"


@dataclass
class RedFlag:
    """A red flag in a training email."""
    id: str
    category: str
    description: str
    hint: str
    explanation: str
    location: str  # Where in the email (subject, body, sender, url, header)
    difficulty: DifficultyLevel
    is_critical: bool = False


@dataclass
class TrainingEmail:
    """A training email example."""
    id: str
    subject: str
    from_header: str
    body_preview: str
    is_phishing: bool
    red_flags: List[RedFlag] = field(default_factory=list)
    difficulty: DifficultyLevel = DifficultyLevel.BEGINNER
    category: str = "general"
    explanation: str = ""


@dataclass
class ChallengeQuestion:
    """A single challenge question."""
    id: str
    question: str
    options: List[str]
    correct_answer: int  # Index of correct option
    explanation: str
    hint: str
    points: int = 10


@dataclass
class TrainingChallenge:
    """A training challenge for users."""
    id: str
    title: str
    description: str
    challenge_type: ChallengeType
    difficulty: DifficultyLevel
    email: TrainingEmail
    questions: List[ChallengeQuestion] = field(default_factory=list)
    time_limit_seconds: int = 300
    passing_score: int = 70


@dataclass
class UserProgress:
    """User's training progress."""
    user_id: str
    challenges_completed: int = 0
    challenges_passed: int = 0
    total_score: int = 0
    max_possible_score: int = 0
    current_streak: int = 0
    best_streak: int = 0
    difficulty_level: DifficultyLevel = DifficultyLevel.BEGINNER
    badges_earned: List[str] = field(default_factory=list)
    weak_areas: List[str] = field(default_factory=list)
    strong_areas: List[str] = field(default_factory=list)
    last_activity: Optional[datetime] = None


@dataclass
class ChallengeResult:
    """Result of a completed challenge."""
    challenge_id: str
    user_answers: List[int]
    correct_answers: List[int]
    score: int
    max_score: int
    passed: bool
    time_taken_seconds: int
    feedback: List[str] = field(default_factory=list)
    areas_to_improve: List[str] = field(default_factory=list)


# Sample training emails database
_TRAINING_EMAILS = [
    TrainingEmail(
        id="train_001",
        subject="Your PayPal account has been limited",
        from_header="PayPal Security <security@paypa1-verify.com>",
        body_preview="We noticed unusual activity on your account. Please verify your identity within 24 hours or your account will be permanently suspended. Click here to verify now.",
        is_phishing=True,
        difficulty=DifficultyLevel.BEGINNER,
        category="financial",
        explanation="This is a classic PayPal phishing email with multiple red flags: misspelled domain (paypa1 instead of paypal), urgency tactics, threats of account suspension, and generic greeting.",
        red_flags=[
            RedFlag(
                id="rf001",
                category="sender",
                description="Fake domain - 'paypa1-verify.com' uses '1' instead of 'l'",
                hint="Look carefully at the sender's email domain",
                explanation="Phishers often use domains that look similar to real ones. 'paypa1' uses the number '1' instead of lowercase 'l'.",
                location="sender",
                difficulty=DifficultyLevel.BEGINNER,
                is_critical=True,
            ),
            RedFlag(
                id="rf002",
                category="urgency",
                description="24-hour deadline creates artificial urgency",
                hint="Why would a legitimate company give such a short deadline?",
                explanation="Phishers create urgency to prevent you from thinking critically. Real companies rarely give 24-hour ultimatums.",
                location="body",
                difficulty=DifficultyLevel.BEGINNER,
            ),
            RedFlag(
                id="rf003",
                category="threat",
                description="Threat of permanent account suspension",
                hint="Is this threat proportional to the situation?",
                explanation="Extreme threats are designed to scare you into acting without thinking.",
                location="body",
                difficulty=DifficultyLevel.BEGINNER,
            ),
        ],
    ),
    TrainingEmail(
        id="train_002",
        subject="Your Microsoft 365 password will expire in 2 hours",
        from_header="Microsoft Support <support@microsoft-365-verify.net>",
        body_preview="Your password expires in 2 hours. Click the button below to keep your current password and avoid losing access to your emails and files.",
        is_phishing=True,
        difficulty=DifficultyLevel.BEGINNER,
        category="credential",
        explanation="Microsoft doesn't send password expiry emails with 2-hour deadlines, and legitimate Microsoft emails come from microsoft.com domains.",
        red_flags=[
            RedFlag(
                id="rf004",
                category="sender",
                description="Suspicious domain - not from microsoft.com",
                hint="Check if the domain is the official Microsoft domain",
                explanation="Microsoft emails come from @microsoft.com, not from third-party domains like 'microsoft-365-verify.net'.",
                location="sender",
                difficulty=DifficultyLevel.BEGINNER,
                is_critical=True,
            ),
            RedFlag(
                id="rf005",
                category="urgency",
                description="Unrealistic 2-hour deadline",
                hint="Would Microsoft really give such a short notice?",
                explanation="Password policies typically give days or weeks notice, not hours.",
                location="body",
                difficulty=DifficultyLevel.BEGINNER,
            ),
        ],
    ),
    TrainingEmail(
        id="train_003",
        subject="Invoice #INV-2024-1847 - Payment Required",
        from_header="Accounting <accounting@company.com>",
        body_preview="Please find attached invoice for services rendered. Payment is due within 30 days. If you have any questions, please contact our accounting department.",
        is_phishing=False,
        difficulty=DifficultyLevel.INTERMEDIATE,
        category="business",
        explanation="This appears to be a legitimate business invoice. It has a professional tone, reasonable payment terms (30 days), and no urgency tactics or threats.",
        red_flags=[],
    ),
    TrainingEmail(
        id="train_004",
        subject="Urgent: Wire Transfer Request from CEO",
        from_header="John Smith CEO <ceo@company-secure.info>",
        body_preview="I need you to process an urgent wire transfer of $47,500 to a vendor. I'm in a meeting and can't be reached by phone. Please handle this immediately and confirm when done. Keep this confidential.",
        is_phishing=True,
        difficulty=DifficultyLevel.INTERMEDIATE,
        category="bec",
        explanation="This is a Business Email Compromise (BEC) attack. Red flags include: request for urgency, wire transfer, inability to verify by phone, and request for confidentiality.",
        red_flags=[
            RedFlag(
                id="rf006",
                category="bec",
                description="CEO fraud - impersonating executive",
                hint="Would your CEO really email like this?",
                explanation="Attackers impersonate executives to authorize fraudulent payments. Always verify large transfers through a separate channel.",
                location="sender",
                difficulty=DifficultyLevel.INTERMEDIATE,
                is_critical=True,
            ),
            RedFlag(
                id="rf007",
                category="urgency",
                description="Urgent request with no phone verification",
                hint="Why can't you call to verify?",
                explanation="The 'can't be reached by phone' is designed to prevent you from verifying the request.",
                location="body",
                difficulty=DifficultyLevel.INTERMEDIATE,
            ),
            RedFlag(
                id="rf008",
                category="secrecy",
                description="Request for confidentiality",
                hint="Why would a legitimate transfer need to be secret?",
                explanation="Requests for secrecy are designed to isolate you and prevent others from catching the scam.",
                location="body",
                difficulty=DifficultyLevel.INTERMEDIATE,
            ),
        ],
    ),
    TrainingEmail(
        id="train_005",
        subject="Your Amazon order #112-4857392-1847562",
        from_header="Amazon.com <auto-confirm@amazon.com>",
        body_preview="Your order has shipped! Track your package: Expected delivery: Thursday, January 2nd. Order total: $42.99",
        is_phishing=False,
        difficulty=DifficultyLevel.BEGINNER,
        category="transactional",
        explanation="This is a legitimate Amazon shipping confirmation. It comes from a valid amazon.com domain, has specific order details, and doesn't ask for any action or personal information.",
        red_flags=[],
    ),
    TrainingEmail(
        id="train_006",
        subject="Connect your crypto wallet to claim 5 ETH airdrop",
        from_header="Ethereum Foundation <giveaway@eth-airdrop-official.io>",
        body_preview="Congratulations! You've been selected for our exclusive ETH airdrop. Connect your wallet now to claim your 5 ETH. Only 1000 spots remaining!",
        is_phishing=True,
        difficulty=DifficultyLevel.INTERMEDIATE,
        category="crypto",
        explanation="This is a cryptocurrency scam. The Ethereum Foundation doesn't do random airdrops, and asking to 'connect your wallet' is a common way to steal funds.",
        red_flags=[
            RedFlag(
                id="rf009",
                category="crypto",
                description="Fake airdrop requiring wallet connection",
                hint="Why would connecting your wallet be needed?",
                explanation="Connecting your wallet to malicious sites allows attackers to drain your funds. Legitimate airdrops don't require this.",
                location="body",
                difficulty=DifficultyLevel.INTERMEDIATE,
                is_critical=True,
            ),
            RedFlag(
                id="rf010",
                category="sender",
                description="Not from official Ethereum Foundation domain",
                hint="What is the real Ethereum Foundation domain?",
                explanation="The official domain is ethereum.org, not 'eth-airdrop-official.io'.",
                location="sender",
                difficulty=DifficultyLevel.INTERMEDIATE,
            ),
            RedFlag(
                id="rf011",
                category="scarcity",
                description="False scarcity - 'Only 1000 spots'",
                hint="Is this urgency legitimate?",
                explanation="Artificial scarcity is used to pressure quick decisions without verification.",
                location="body",
                difficulty=DifficultyLevel.BEGINNER,
            ),
        ],
    ),
]


def _generate_questions_for_email(email: TrainingEmail) -> List[ChallengeQuestion]:
    """Generate quiz questions for a training email."""
    questions = []
    
    # Basic question: Is it phishing?
    questions.append(ChallengeQuestion(
        id=f"{email.id}_q1",
        question="Is this email a phishing attempt?",
        options=["Yes, this is phishing", "No, this is legitimate", "Not sure"],
        correct_answer=0 if email.is_phishing else 1,
        explanation=email.explanation,
        hint="Look for red flags in the sender, content, and any requests made.",
        points=10,
    ))
    
    if email.is_phishing and email.red_flags:
        # Question about the most critical red flag
        critical_flags = [f for f in email.red_flags if f.is_critical]
        if critical_flags:
            flag = critical_flags[0]
            questions.append(ChallengeQuestion(
                id=f"{email.id}_q2",
                question="What is the most critical red flag in this email?",
                options=[
                    flag.description,
                    "The email is too long",
                    "The subject line is boring",
                    "There are no red flags",
                ],
                correct_answer=0,
                explanation=flag.explanation,
                hint=flag.hint,
                points=15,
            ))
        
        # Question about sender analysis
        sender_flags = [f for f in email.red_flags if f.location == "sender"]
        if sender_flags:
            questions.append(ChallengeQuestion(
                id=f"{email.id}_q3",
                question="What's wrong with the sender's email address?",
                options=[
                    sender_flags[0].description,
                    "Nothing, it looks legitimate",
                    "It's from a company I don't know",
                    "The name is too long",
                ],
                correct_answer=0,
                explanation=sender_flags[0].explanation,
                hint="Examine the domain carefully, character by character.",
                points=15,
            ))
    
    return questions


def get_training_challenge(
    difficulty: DifficultyLevel = DifficultyLevel.BEGINNER,
    challenge_type: ChallengeType = ChallengeType.SPOT_THE_FLAGS,
    category: Optional[str] = None,
) -> TrainingChallenge:
    """
    Get a training challenge for the user.
    
    Args:
        difficulty: Desired difficulty level
        challenge_type: Type of challenge
        category: Optional category filter (financial, bec, crypto, etc.)
        
    Returns:
        TrainingChallenge with email and questions
    """
    # Filter emails by criteria
    eligible_emails = [
        e for e in _TRAINING_EMAILS
        if e.difficulty == difficulty or difficulty == DifficultyLevel.BEGINNER
    ]
    
    if category:
        eligible_emails = [e for e in eligible_emails if e.category == category]
    
    if not eligible_emails:
        eligible_emails = _TRAINING_EMAILS[:3]  # Fallback
    
    # Select random email
    email = random.choice(eligible_emails)
    
    # Generate questions
    questions = _generate_questions_for_email(email)
    
    # Create challenge
    challenge_id = hashlib.md5(f"{email.id}_{datetime.now().isoformat()}".encode()).hexdigest()[:12]
    
    return TrainingChallenge(
        id=challenge_id,
        title=f"Analyze: {email.subject[:40]}...",
        description=f"Examine this email and identify if it's a phishing attempt. Look for red flags in the sender, content, and any suspicious requests.",
        challenge_type=challenge_type,
        difficulty=difficulty,
        email=email,
        questions=questions,
        time_limit_seconds=300 if difficulty == DifficultyLevel.BEGINNER else 180,
        passing_score=60 if difficulty == DifficultyLevel.BEGINNER else 70,
    )


def evaluate_challenge(
    challenge: TrainingChallenge,
    user_answers: List[int],
    time_taken: int,
) -> ChallengeResult:
    """
    Evaluate a user's challenge submission.
    
    Args:
        challenge: The challenge that was attempted
        user_answers: User's answers (indices)
        time_taken: Time taken in seconds
        
    Returns:
        ChallengeResult with score and feedback
    """
    correct_answers = [q.correct_answer for q in challenge.questions]
    
    score = 0
    max_score = 0
    feedback = []
    areas_to_improve = []
    
    for i, (question, user_ans) in enumerate(zip(challenge.questions, user_answers)):
        max_score += question.points
        
        if user_ans == question.correct_answer:
            score += question.points
            feedback.append(f"✅ Question {i+1}: Correct! {question.explanation}")
        else:
            feedback.append(f"❌ Question {i+1}: Incorrect. {question.explanation}")
            
            # Track areas to improve
            if "sender" in question.id or "sender" in question.question.lower():
                areas_to_improve.append("sender_analysis")
            if "url" in question.id or "url" in question.question.lower():
                areas_to_improve.append("url_analysis")
            if "urgent" in question.explanation.lower():
                areas_to_improve.append("urgency_detection")
    
    passed = (score / max_score * 100) >= challenge.passing_score if max_score > 0 else False
    
    return ChallengeResult(
        challenge_id=challenge.id,
        user_answers=user_answers,
        correct_answers=correct_answers,
        score=score,
        max_score=max_score,
        passed=passed,
        time_taken_seconds=time_taken,
        feedback=feedback,
        areas_to_improve=list(set(areas_to_improve)),
    )


def get_learning_tip(area: str) -> str:
    """Get a learning tip for a specific area."""
    tips = {
        "sender_analysis": "Always check the full email address, not just the display name. Hover over the sender to see the actual domain.",
        "url_analysis": "Before clicking any link, hover over it to see the real URL. Look for misspellings or suspicious domains.",
        "urgency_detection": "Be suspicious of any email creating artificial urgency. Legitimate companies rarely demand immediate action.",
        "bec_detection": "For any financial request, verify through a separate channel (phone call, in-person) before acting.",
        "credential_protection": "Never enter passwords on pages you reached through email links. Type the URL directly.",
        "attachment_safety": "Be cautious of unexpected attachments, especially executable files (.exe, .zip, .js).",
    }
    return tips.get(area, "Stay vigilant and when in doubt, verify through official channels.")


def get_available_categories() -> List[Dict[str, str]]:
    """Get available training categories."""
    return [
        {"id": "financial", "name": "Financial Scams", "description": "PayPal, bank, and payment phishing"},
        {"id": "credential", "name": "Credential Theft", "description": "Password and login phishing"},
        {"id": "bec", "name": "Business Email Compromise", "description": "CEO fraud and wire transfer scams"},
        {"id": "crypto", "name": "Cryptocurrency Scams", "description": "Wallet drainers and fake airdrops"},
        {"id": "shipping", "name": "Shipping Scams", "description": "Fake delivery notifications"},
        {"id": "tech_support", "name": "Tech Support Scams", "description": "Fake security alerts"},
    ]

