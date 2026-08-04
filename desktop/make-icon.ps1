# make-icon.ps1 — draws app.ico for the desktop shell.
#
# Renders a padlock at each icon size from vector primitives (rather than
# downscaling one bitmap, which turns to mush at 16px) and writes a real
# multi-size .ico.
#
# Every entry is an uncompressed 32-bit DIB. PNG-compressed entries would make
# the file ~8x smaller and the Windows shell reads them fine, but System.Drawing
# cannot decode them (Icon.ToBitmap throws), so anything inspecting the icon
# through .NET would break. A third of a megabyte is not worth that.

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$OutFile = Join-Path $PSScriptRoot 'app.ico'
$Sizes   = 16, 32, 48, 64, 128, 256

function New-IconBitmap([int]$S) {
  $bmp = New-Object System.Drawing.Bitmap($S, $S, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g   = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode     = 'AntiAlias'
  $g.InterpolationMode = 'HighQualityBicubic'
  $g.PixelOffsetMode   = 'HighQuality'
  $g.Clear([System.Drawing.Color]::Transparent)

  # Rounded-square tile in the app's accent blue.
  $pad    = [Math]::Max(1, [int]($S * 0.045))
  $side   = $S - 2 * $pad
  $radius = [Math]::Max(2, [int]($S * 0.22))
  $tile   = New-Object System.Drawing.Drawing2D.GraphicsPath
  $d      = $radius * 2
  $tile.AddArc($pad, $pad, $d, $d, 180, 90)
  $tile.AddArc($pad + $side - $d, $pad, $d, $d, 270, 90)
  $tile.AddArc($pad + $side - $d, $pad + $side - $d, $d, $d, 0, 90)
  $tile.AddArc($pad, $pad + $side - $d, $d, $d, 90, 90)
  $tile.CloseFigure()

  $p0 = New-Object System.Drawing.Point -ArgumentList $pad, $pad
  $p1 = New-Object System.Drawing.Point -ArgumentList ($pad + $side), ($pad + $side)
  $c0 = [System.Drawing.ColorTranslator]::FromHtml('#6d9bf5')
  $c1 = [System.Drawing.ColorTranslator]::FromHtml('#3f6fd1')
  $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush -ArgumentList $p0, $p1, $c0, $c1
  $g.FillPath($brush, $tile)

  # Padlock, in white, centred on the tile.
  $white     = [System.Drawing.Brushes]::White
  $bodyW     = $S * 0.44
  $bodyH     = $S * 0.32
  $bodyX     = ($S - $bodyW) / 2
  $bodyY     = $S * 0.50
  $bodyR     = [Math]::Max(1.0, $S * 0.06)

  $body = New-Object System.Drawing.Drawing2D.GraphicsPath
  $bd   = $bodyR * 2
  $body.AddArc($bodyX, $bodyY, $bd, $bd, 180, 90)
  $body.AddArc($bodyX + $bodyW - $bd, $bodyY, $bd, $bd, 270, 90)
  $body.AddArc($bodyX + $bodyW - $bd, $bodyY + $bodyH - $bd, $bd, $bd, 0, 90)
  $body.AddArc($bodyX, $bodyY + $bodyH - $bd, $bd, $bd, 90, 90)
  $body.CloseFigure()
  $g.FillPath($white, $body)

  # Shackle: a half-ring sitting on top of the body.
  $shW   = $bodyW * 0.62
  $shTh  = [Math]::Max(1.2, $S * 0.075)
  $shX   = ($S - $shW) / 2
  $shY   = $S * 0.28
  $shH   = ($bodyY - $shY) * 2
  $pen   = New-Object System.Drawing.Pen -ArgumentList ([System.Drawing.Color]::White), ([float]$shTh)
  $pen.StartCap = 'Round'; $pen.EndCap = 'Round'
  $g.DrawArc($pen, $shX, $shY, $shW, $shH, 180, 180)

  # Keyhole punched out of the body, in the tile colour.
  if ($S -ge 32) {
    $khR = $S * 0.055
    $khX = ($S - $khR * 2) / 2
    $khY = $bodyY + $bodyH * 0.28
    $hole = New-Object System.Drawing.Drawing2D.GraphicsPath
    $hole.AddEllipse([float]$khX, [float]$khY, [float]($khR * 2), [float]($khR * 2))
    $slot = New-Object System.Drawing.RectangleF -ArgumentList `
      ([float]($S / 2 - $khR * 0.55)), ([float]($khY + $khR)), ([float]($khR * 1.1)), ([float]($bodyH * 0.36))
    $hole.AddRectangle($slot)
    $holeColor = [System.Drawing.ColorTranslator]::FromHtml('#4b7fdd')
    $holeBrush = New-Object System.Drawing.SolidBrush -ArgumentList $holeColor
    $g.FillPath($holeBrush, $hole)
    $holeBrush.Dispose(); $hole.Dispose()
  }

  $pen.Dispose(); $brush.Dispose(); $tile.Dispose(); $body.Dispose(); $g.Dispose()
  return $bmp
}

# --- encode one bitmap as an uncompressed 32-bit DIB icon image --------------
function ConvertTo-DibBytes([System.Drawing.Bitmap]$bmp) {
  $w = $bmp.Width; $h = $bmp.Height
  $rect = New-Object System.Drawing.Rectangle(0, 0, $w, $h)
  $data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly,
                        [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $pixels = New-Object byte[] ($data.Stride * $h)
  [System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $pixels, 0, $pixels.Length)
  $bmp.UnlockBits($data)

  $ms = New-Object System.IO.MemoryStream
  $bw = New-Object System.IO.BinaryWriter($ms)
  $maskStride = [int]([Math]::Floor(($w + 31) / 32) * 4)

  # BITMAPINFOHEADER — height is doubled to cover the (unused) AND mask.
  $bw.Write([uint32]40); $bw.Write([int32]$w); $bw.Write([int32]($h * 2))
  $bw.Write([uint16]1);  $bw.Write([uint16]32); $bw.Write([uint32]0)
  $bw.Write([uint32]($w * $h * 4 + $maskStride * $h))
  $bw.Write([int32]0); $bw.Write([int32]0); $bw.Write([uint32]0); $bw.Write([uint32]0)

  # BGRA rows, bottom-up.
  for ($y = $h - 1; $y -ge 0; $y--) { $bw.Write($pixels, $y * $data.Stride, $w * 4) }
  # AND mask: zeroed — the alpha channel already carries transparency.
  $bw.Write((New-Object byte[] ($maskStride * $h)))

  $bw.Flush(); $bytes = $ms.ToArray(); $bw.Dispose(); $ms.Dispose()
  return $bytes
}

function ConvertTo-PngBytes([System.Drawing.Bitmap]$bmp) {
  $ms = New-Object System.IO.MemoryStream
  $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
  $bytes = $ms.ToArray(); $ms.Dispose()
  return $bytes
}

# --- assemble the .ico -------------------------------------------------------
$images = @()
foreach ($s in $Sizes) {
  $bmp = New-IconBitmap $s
  $bytes = ConvertTo-DibBytes $bmp
  if ($null -eq $bytes -or $bytes.Length -lt 100) {
    throw ("encoder produced {0} bytes for size {1} (type {2})" -f `
      $(if ($null -eq $bytes) { 0 } else { $bytes.Length }), $s, $(if ($null -eq $bytes) { 'null' } else { $bytes.GetType().FullName }))
  }
  $images += [pscustomobject]@{ Size = $s; Bytes = [byte[]]$bytes }
  $bmp.Dispose()
}

$fs = [System.IO.File]::Create($OutFile)
$bw = New-Object System.IO.BinaryWriter($fs)
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$images.Count)   # ICONDIR

$offset = 6 + 16 * $images.Count
foreach ($img in $images) {
  $dim = if ($img.Size -ge 256) { 0 } else { $img.Size }                       # 0 means 256
  $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
  $bw.Write([uint16]1); $bw.Write([uint16]32)
  $bw.Write([uint32]$img.Bytes.Length); $bw.Write([uint32]$offset)
  $offset += $img.Bytes.Length
}
foreach ($img in $images) { $bw.Write($img.Bytes) }
$bw.Flush(); $bw.Dispose(); $fs.Dispose()

"wrote {0} ({1:N0} bytes, {2} sizes: {3})" -f $OutFile, (Get-Item $OutFile).Length, $images.Count, ($Sizes -join ', ')
