from pydantic import BaseModel, ConfigDict, Field


class AssetCreate(BaseModel):
    name: str
    hostname: str
    owner: str
    environment: str


class Asset(AssetCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int


class VulnerabilityCreate(BaseModel):
    asset_id: int
    cve_id: str
    severity: str
    cvss_score: float = Field(ge=0, le=10)
    status: str = "open"


class Vulnerability(VulnerabilityCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
