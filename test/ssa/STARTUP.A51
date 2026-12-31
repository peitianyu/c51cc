; C51CC Startup file
; Placed at code address 0x0000 by the linker (first object in link order).
; Data/IDATA zero-init is emitted by c51_output only for referenced symbols.

?C_STARTUP:
    MOV SP, #07H
    LJMP _main
