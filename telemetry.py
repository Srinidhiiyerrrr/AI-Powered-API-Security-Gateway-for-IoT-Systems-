"""Shared data contract. Keep credentials out of telemetry and validation errors."""

from typing import Annotated

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

DeviceID = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.:-]{1,80}$")]
Metadata = Annotated[str, Field(min_length=1, max_length=100, pattern=r"^[ -~]+$")]
Number = Annotated[float, Field(strict=True, allow_inf_nan=False)]
SENSORS = ("temperature", "humidity", "gas", "pressure", "battery")


class TokenRequest(BaseModel):
    device_id: DeviceID
    api_key: str = Field(min_length=1, max_length=512, repr=False)


class Telemetry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    device_id: DeviceID
    chip_id: Metadata | None = None
    firmware_version: Metadata | None = None
    temperature: Number | None = None
    humidity: Number | None = None
    gas: Number | None = None
    pressure: Number | None = None
    battery: Number | None = None

    @property
    def readings(self):
        return {name: getattr(self, name) for name in SENSORS if getattr(self, name) is not None}

    @model_validator(mode="after")
    def require_readings(self):
        if not self.readings:
            raise ValueError("At least one sensor reading is required")
        return self


class Submission(Telemetry):
    api_key: str | None = Field(default=None, max_length=512, exclude=True, repr=False)


def create_app(title):
    app = FastAPI(title=title)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        # Default validation errors can echo the entire input, including keys.
        return JSONResponse({"status": "error", "reason": "Invalid request body"}, status_code=422)

    return app
