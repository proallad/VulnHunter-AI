from pydantic import BaseModel


class ScanIn(BaseModel):
    url: str