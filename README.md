# Huellas de Plan B

Lista pública de huellas (sha256) de lo que el Panel Plan B puede instalar en las webs de los clientes:

- cada versión del **conector** (archivo a archivo, sin las claves de alta, que cambian en cada descarga);
- los **paquetes oficiales de los plugins y temas de Envato**, descargados aquí directamente de Envato.

Cada web, antes de instalar algo que le manda el panel, comprueba que su huella está en `huellas.json`.
Si alguien tocara el servidor del panel, lo que preparase allí no estaría en esta lista y las webs no lo instalarían.

**Este repositorio tiene que ser público.** Si se pone en privado, las webs no pueden leer la lista y dejan de actualizar el conector.

**El código del conector no va aquí, solo sus huellas.** Para publicar una versión nueva:

1. Copiar su carpeta a `conector/planb-conector/` (git la ignora, no se sube).
2. Ejecutar `php scripts/huellas.php`.
3. Subir solo `huellas.json`.

Lo de Envato lo calcula una tarea de GitHub (`.github/workflows/huellas.yml`) cada 3 horas.
Aquí no hay nada secreto. El token de Envato solo está en los *secrets* del repositorio.
