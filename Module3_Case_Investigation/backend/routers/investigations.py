from fastapi import APIRouter, HTTPException
from backend.services import investigations_service as service

router = APIRouter(
    prefix="/api",
    tags=["Case Management"]
)


# =====================================
# FRAUD CASE - READ
# =====================================

@router.get("/cases")
def get_cases():
    return service.get_all_cases()


@router.get("/cases/{case_id}")
def get_case(case_id: int):
    case = service.get_case_by_id(case_id)

    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    return case


# =====================================
# FRAUD CASE - CREATE
# =====================================

@router.post("/cases")
def create_case(data: dict):
    try:
        result = service.create_case(data)
        return result

    except Exception as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )
    
# =====================================
# FRAUD CASE - UPDATE
# =====================================

@router.put("/cases/{case_id}")
def update_case(case_id: int, data: dict):
    try:
        updated = service.update_case(case_id, data)

        if not updated:
            raise HTTPException(status_code=404, detail="Case not found")

        return {"message": "Case updated successfully"}

    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(status_code=400, detail=str(error))


# =====================================
# FRAUD CASE - DELETE
# =====================================

@router.delete("/cases/{case_id}")
def delete_case(case_id: int):
    try:
        deleted = service.delete_case(case_id)

        if not deleted:
            raise HTTPException(status_code=404, detail="Case not found")

        return {"message": "Case deleted successfully"}

    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(status_code=400, detail=str(error))


# =====================================
# INVESTIGATOR API
# =====================================

@router.get("/investigators")
def get_investigators():
    return service.get_all_investigators()


@router.get("/investigators/{investigator_id}")
def get_investigator(investigator_id: int):
    investigator = service.get_investigator_by_id(investigator_id)

    if not investigator:
        raise HTTPException(
            status_code=404,
            detail="Investigator not found"
        )

    return investigator


@router.post("/investigators")
def create_investigator(data: dict):
    try:
        return service.create_investigator(data)
    except Exception as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.put("/investigators/{investigator_id}")
def update_investigator(investigator_id: int, data: dict):
    try:
        updated = service.update_investigator(investigator_id, data)

        if not updated:
            raise HTTPException(
                status_code=404,
                detail="Investigator not found"
            )

        return {"message": "Investigator updated successfully"}

    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.delete("/investigators/{investigator_id}")
def delete_investigator(investigator_id: int):
    try:
        deleted = service.delete_investigator(investigator_id)

        if not deleted:
            raise HTTPException(
                status_code=404,
                detail="Investigator not found"
            )

        return {"message": "Investigator deleted successfully"}

    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(status_code=400, detail=str(error)) 

# =====================================
# INVESTIGATION PROGRESS API
# =====================================

@router.get("/investigation-progress")
def get_progress():
    return service.get_all_progress()


@router.post("/investigation-progress")
def create_progress(data: dict):
    try:
        return service.create_progress(data)
    except Exception as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.put("/investigation-progress/{progress_id}")
def update_progress(progress_id: int, data: dict):
    try:
        updated = service.update_progress(progress_id, data)

        if not updated:
            raise HTTPException(
                status_code=404,
                detail="Investigation progress not found"
            )

        return {"message": "Investigation progress updated successfully"}

    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.delete("/investigation-progress/{progress_id}")
def delete_progress(progress_id: int):
    try:
        deleted = service.delete_progress(progress_id)

        if not deleted:
            raise HTTPException(
                status_code=404,
                detail="Investigation progress not found"
            )

        return {"message": "Investigation progress deleted successfully"}

    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(status_code=400, detail=str(error))


