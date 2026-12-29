
from fastapi import APIRouter, HTTPException, status

from backend.schemas.fraud_types_schema import (
    FraudTypeCreate,
    FraudTypeUpdate
)

from backend.services import fraud_types_service


router = APIRouter(
    prefix="/fraud-types",
    tags=["Fraud Category Management"]
)


# CREATE - Add fraud category
@router.post("/", status_code=status.HTTP_201_CREATED)
def create_fraud_type(data: FraudTypeCreate):
    try:
        fraud_type_id = fraud_types_service.create_fraud_type(data)

        return {
            "message": "Fraud category created successfully",
            "fraud_type_id": fraud_type_id
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# READ - Get all fraud categories
@router.get("/")
def get_all_fraud_types():
    return {
        "fraud_types": fraud_types_service.get_all_fraud_types()
    }


# READ - Get fraud category by ID
@router.get("/{fraud_type_id}")
def get_fraud_type(fraud_type_id: int):
    result = fraud_types_service.get_fraud_type(fraud_type_id)

    if not result:
        raise HTTPException(status_code=404, detail="Fraud category not found")

    return result


# UPDATE - Edit fraud category
@router.put("/{fraud_type_id}")
def update_fraud_type(fraud_type_id: int, data: FraudTypeUpdate):
    affected = fraud_types_service.update_fraud_type(fraud_type_id, data)

    if affected == 0 and not fraud_types_service.get_fraud_type(fraud_type_id):
        raise HTTPException(status_code=404, detail="Fraud category not found")

    return {"message": "Fraud category updated successfully"}


# DELETE - Delete fraud category
@router.delete("/{fraud_type_id}")
def delete_fraud_type(fraud_type_id: int):
    affected = fraud_types_service.delete_fraud_type(fraud_type_id)

    if affected == 0:
        raise HTTPException(status_code=404, detail="Fraud category not found")

    return {"message": "Fraud category deleted successfully"}
