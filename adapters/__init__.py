"""Registry of all 10 isolated Week-1 provenance audit adapters."""

from .anthropic_doc import run_anthropic_doc
from .bfl_flux import run_bfl_flux
from .bytedance_video import run_bytedance_video
from .elevenlabs_tts import run_elevenlabs_tts
from .google_imagen import run_google_imagen
from .kling_video import run_kling_video
from .mistral_img import run_mistral_image
from .openai_img import run_openai_image
from .runway_video import run_runway_video
from .synthesia_video import run_synthesia_video

ADAPTERS = {
    "openai": run_openai_image,
    "google": run_google_imagen,
    "bfl": run_bfl_flux,
    "elevenlabs": run_elevenlabs_tts,
    "runway": run_runway_video,
    "synthesia": run_synthesia_video,
    "mistral": run_mistral_image,
    "anthropic": run_anthropic_doc,
    "kling": run_kling_video,
    "bytedance": run_bytedance_video,
}
