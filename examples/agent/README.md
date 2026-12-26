# Ejemplo de agente: NODO Gate

Este ejemplo usa únicamente la biblioteca estándar de Python y requiere un token de agente con el scope `approval:request`.

En PowerShell:

```powershell
$env:NODO_AGENT_TOKEN = "nodo_agent_..."
$env:NODO_API_URL = "http://127.0.0.1:8765"
python examples/agent/request_human_review.py
```

El ejemplo crea una solicitud pendiente para revisión humana. La aprobación o el rechazo solo actualizan el registro; no lanzan una tarea ni controlan hardware.
