from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator

SupportedLanguage = Literal["en", "ms", "zh"]
SupportedEntityType = Literal["url", "phone", "email", "organization"]


class ChatHistoryItem(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., min_length=1, max_length=1500)


class AIChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    language: SupportedLanguage = "en"
    history: list[ChatHistoryItem] = Field(default_factory=list, max_length=10)

    @field_validator("message")
    @classmethod
    def strip_message(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Please enter a message.")
        return cleaned


class ScamAnalysisRequest(BaseModel):
    content: str = Field(..., min_length=5, max_length=4000)
    channel: Literal["sms", "whatsapp", "email", "social_media", "other"] = "other"
    language: SupportedLanguage = "en"

    @field_validator("content")
    @classmethod
    def strip_content(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("Please paste at least 5 characters of suspicious text to analyse.")
        return cleaned


class EntityVerifyAIRequest(BaseModel):
    entity_type: SupportedEntityType
    entity_value: str = Field(..., min_length=2, max_length=255)
    context: Optional[str] = Field(default=None, max_length=500)
    language: SupportedLanguage = "en"

    @field_validator("entity_value")
    @classmethod
    def strip_entity_value(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Please enter a valid value to check.")
        return cleaned


class FraudIntelSummaryRequest(BaseModel):
    question: Optional[str] = Field(default=None, max_length=500)
    language: SupportedLanguage = "en"
