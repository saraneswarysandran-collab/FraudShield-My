from typing import Optional
from pydantic import BaseModel, Field


class FraudTypeCreate(BaseModel):
    type_name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = None


class FraudTypeUpdate(BaseModel):
    type_name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = None