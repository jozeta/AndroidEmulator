.method public static arr()V
    .locals 2

    const/4 v0, 0x3

    new-array v0, v0, [I

    fill-array-data v0, :array_0

    const/4 v1, 0x2

    new-array v1, v1, [B

    fill-array-data v1, :array_1

    return-void

    nop

    :array_0
    .array-data 4
        0x1
        0x3fc00000    # 1.5f
        -0x1
    .end array-data

    :array_1
    .array-data 1
        -0x1t
        0x5t
    .end array-data
.end method
