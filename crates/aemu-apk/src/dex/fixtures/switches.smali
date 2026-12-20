.method public static sw(I)I
    .locals 1

    packed-switch p0, :pswitch_data_0

    sparse-switch p0, :sswitch_data_0

    :pswitch_0
    :sswitch_0
    const/4 v0, 0x0

    :pswitch_1
    :sswitch_1
    return v0

    :pswitch_data_0
    .packed-switch 0x1
        :pswitch_0
        :pswitch_1
    .end packed-switch

    :sswitch_data_0
    .sparse-switch
        -0x1 -> :sswitch_0
        0x64 -> :sswitch_1
    .end sparse-switch
.end method
