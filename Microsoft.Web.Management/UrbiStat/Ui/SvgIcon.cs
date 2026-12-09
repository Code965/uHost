// Copyright (c) 2026 uHost contributors.
//
// Minimal SVG renderer for the uHost icon set (docs/design/uhost-redesign): the icons are simple stroked/filled
// shapes (path, circle, rect, line, polyline, polygon, ellipse, g) on a small viewBox, so GDI+ can draw them crisply at
// any size and DPI without an external SVG library. Assets are embedded resources of this assembly, parsed with
// DTDs prohibited and no resolver (they are trusted build inputs, but the parser stays safe anyway).

namespace UrbiStat.uHost.Ui
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Drawing;
    using System.Drawing.Drawing2D;
    using System.Globalization;
    using System.IO;
    using System.Reflection;
    using System.Xml;

    public static class SvgIcon
    {
        private static readonly ConcurrentDictionary<string, XmlDocument> Documents = new ConcurrentDictionary<string, XmlDocument>();
        private static readonly ConcurrentDictionary<string, Bitmap> Bitmaps = new ConcurrentDictionary<string, Bitmap>();

        /// <summary>Returns true when the embedded asset exists (for example "features/logging").</summary>
        public static bool Exists(string name)
        {
            return Load(name) != null;
        }

        /// <summary>Renders an embedded icon ("features/logging", "actions/start", "brand/uhost-mark") to a cached bitmap.</summary>
        public static Bitmap Render(string name, int size, Color currentColor)
        {
            // uHost: a bitmap is always returned (blank when the icon cannot be drawn); the size is clamped so that a
            // bad layout value cannot make new Bitmap throw or allocate a huge image.
            size = Math.Max(1, Math.Min(size, MaxBitmapSize));
            var key = string.Format(CultureInfo.InvariantCulture, "{0}|{1}|{2}", name, size, currentColor.ToArgb());
            return Bitmaps.GetOrAdd(key, _ =>
            {
                var bitmap = new Bitmap(size, size);
                using (var g = Graphics.FromImage(bitmap))
                {
                    Draw(g, name, new RectangleF(0, 0, size, size), currentColor);
                }

                return bitmap;
            });
        }

        /// <summary>
        /// Draws an embedded icon scaled into the given bounds. Never throws: malformed or unsupported data draws
        /// nothing (or skips the offending shape), because this runs inside paint handlers.
        /// </summary>
        public static void Draw(Graphics g, string name, RectangleF bounds, Color currentColor)
        {
            if (g == null || string.IsNullOrEmpty(name) || !IsPositive(bounds.Width) || !IsPositive(bounds.Height))
            {
                return;
            }

            var document = Load(name);
            var root = document?.DocumentElement;
            if (root == null)
            {
                return;
            }

            // viewBox must be "minX minY width height" with finite values and a positive width and height.
            var viewBox = Numbers(Attr(root, "viewBox") ?? "0 0 24 24");
            if (viewBox.Length < 4 || !IsFinite(viewBox[0]) || !IsFinite(viewBox[1]) || !IsPositive(viewBox[2]) || !IsPositive(viewBox[3]))
            {
                return;
            }

            float scale = Math.Min(bounds.Width / viewBox[2], bounds.Height / viewBox[3]);
            if (!IsPositive(scale))
            {
                return;
            }

            GraphicsState state = null;
            try
            {
                state = g.Save();
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.TranslateTransform(bounds.X + (bounds.Width - (viewBox[2] * scale)) / 2, bounds.Y + (bounds.Height - (viewBox[3] * scale)) / 2);
                g.ScaleTransform(scale, scale);
                g.TranslateTransform(-viewBox[0], -viewBox[1]);

                var style = new Style { Fill = "black", Stroke = "none", StrokeWidth = 1f, LineCap = "butt", LineJoin = "miter" };
                DrawChildren(g, root, style.Inherit(root), currentColor, 0);
            }
            catch (Exception)
            {
                // Rendering an icon must never break painting (GDI+ reports invalid geometry as OutOfMemory/Argument/
                // Overflow exceptions): draw nothing more.
            }
            finally
            {
                if (state != null)
                {
                    try
                    {
                        g.Restore(state);
                    }
                    catch (Exception)
                    {
                        // The Graphics object may already be unusable; nothing else to restore.
                    }
                }
            }
        }

        private const int MaxBitmapSize = 1024;
        private const int MaxGroupDepth = 32;

        private static bool IsFinite(float value) => !float.IsNaN(value) && !float.IsInfinity(value);

        private static bool IsPositive(float value) => IsFinite(value) && value > 0;

        private static XmlDocument Load(string name)
        {
            return Documents.GetOrAdd(name, n =>
            {
                try
                {
                    var resource = "UrbiStat.uHost.Ui.Assets." + n.Replace('/', '.') + ".svg";
                    var assembly = typeof(SvgIcon).Assembly;
                    var stream = assembly.GetManifestResourceStream(resource) ?? FindResource(assembly, n);
                    if (stream == null)
                    {
                        return null;
                    }

                    using (stream)
                    {
                        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
                        using (var reader = XmlReader.Create(stream, settings))
                        {
                            var document = new XmlDocument { XmlResolver = null };
                            document.Load(reader);
                            return document;
                        }
                    }
                }
                catch (XmlException)
                {
                    // Malformed asset: treated as missing (nothing is drawn).
                    return null;
                }
            });
        }

        private static Stream FindResource(Assembly assembly, string name)
        {
            // MSBuild keeps '-' in file names but may mangle folder names: match on the tail.
            var tail = "." + name.Replace('/', '.') + ".svg";
            foreach (var resource in assembly.GetManifestResourceNames())
            {
                if (resource.EndsWith(tail, StringComparison.OrdinalIgnoreCase))
                {
                    return assembly.GetManifestResourceStream(resource);
                }
            }

            return null;
        }

        private sealed class Style
        {
            public string Fill;
            public string Stroke;
            public float StrokeWidth;
            public string LineCap;
            public string LineJoin;

            public Style Inherit(XmlElement element)
            {
                return new Style
                {
                    Fill = Attr(element, "fill") ?? Fill,
                    Stroke = Attr(element, "stroke") ?? Stroke,
                    StrokeWidth = Attr(element, "stroke-width") is string w ? Number(w) : StrokeWidth,
                    LineCap = Attr(element, "stroke-linecap") ?? LineCap,
                    LineJoin = Attr(element, "stroke-linejoin") ?? LineJoin,
                };
            }
        }

        private static void DrawChildren(Graphics g, XmlElement parent, Style style, Color currentColor, int depth)
        {
            if (depth > MaxGroupDepth)
            {
                return;
            }

            foreach (XmlNode node in parent.ChildNodes)
            {
                if (!(node is XmlElement element))
                {
                    continue;
                }

                var own = style.Inherit(element);
                if (element.LocalName == "g")
                {
                    DrawChildren(g, element, own, currentColor, depth + 1);
                    continue;
                }

                try
                {
                    DrawShape(g, element, own, currentColor);
                }
                catch (Exception)
                {
                    // Malformed shape (bad path data, NaN geometry, invalid color): skip it, keep the rest of the icon.
                }
            }
        }

        private static void DrawShape(Graphics g, XmlElement element, Style own, Color currentColor)
        {
            using (var path = BuildShape(element))
            {
                if (path == null)
                {
                    return;
                }

                var fill = ParseColor(own.Fill, currentColor);
                if (fill.HasValue)
                {
                    using (var brush = new SolidBrush(fill.Value))
                    {
                        g.FillPath(brush, path);
                    }
                }

                var stroke = ParseColor(own.Stroke, currentColor);
                if (stroke.HasValue && own.StrokeWidth > 0)
                {
                    using (var pen = new Pen(stroke.Value, own.StrokeWidth))
                    {
                        var cap = own.LineCap == "round" ? LineCap.Round : own.LineCap == "square" ? LineCap.Square : LineCap.Flat;
                        pen.SetLineCap(cap, cap, cap == LineCap.Round ? DashCap.Round : DashCap.Flat);
                        pen.LineJoin = own.LineJoin == "round" ? LineJoin.Round : own.LineJoin == "bevel" ? LineJoin.Bevel : LineJoin.Miter;
                        g.DrawPath(pen, path);
                    }
                }
            }
        }

        private static GraphicsPath BuildShape(XmlElement e)
        {
            var path = new GraphicsPath(FillMode.Winding);
            try
            {
                return FillShape(path, e);
            }
            catch
            {
                path.Dispose();
                throw;
            }
        }

        private static GraphicsPath FillShape(GraphicsPath path, XmlElement e)
        {
            switch (e.LocalName)
            {
                case "path":
                    AddPathData(path, Attr(e, "d") ?? string.Empty);
                    return path;
                case "circle":
                    {
                        float cx = Number(Attr(e, "cx")), cy = Number(Attr(e, "cy")), r = Number(Attr(e, "r"));
                        path.AddEllipse(cx - r, cy - r, 2 * r, 2 * r);
                        return path;
                    }

                case "ellipse":
                    {
                        float cx = Number(Attr(e, "cx")), cy = Number(Attr(e, "cy")), rx = Number(Attr(e, "rx")), ry = Number(Attr(e, "ry"));
                        path.AddEllipse(cx - rx, cy - ry, 2 * rx, 2 * ry);
                        return path;
                    }

                case "rect":
                    {
                        float x = Number(Attr(e, "x")), y = Number(Attr(e, "y")), w = Number(Attr(e, "width")), h = Number(Attr(e, "height"));
                        float rx = Number(Attr(e, "rx") ?? Attr(e, "ry")), ry = Number(Attr(e, "ry") ?? Attr(e, "rx"));
                        AddRoundedRect(path, new RectangleF(x, y, w, h), Math.Min(rx, w / 2), Math.Min(ry, h / 2));
                        return path;
                    }

                case "line":
                    path.AddLine(Number(Attr(e, "x1")), Number(Attr(e, "y1")), Number(Attr(e, "x2")), Number(Attr(e, "y2")));
                    return path;
                case "polyline":
                case "polygon":
                    {
                        var n = Numbers(Attr(e, "points") ?? string.Empty);
                        var points = new List<PointF>();
                        for (int i = 0; i + 1 < n.Length; i += 2)
                        {
                            points.Add(new PointF(n[i], n[i + 1]));
                        }

                        if (points.Count > 1)
                        {
                            path.AddLines(points.ToArray());
                            if (e.LocalName == "polygon")
                            {
                                path.CloseFigure();
                            }
                        }

                        return path;
                    }

                default:
                    path.Dispose();
                    return null;
            }
        }

        private static void AddRoundedRect(GraphicsPath path, RectangleF r, float rx, float ry)
        {
            if (rx <= 0 || ry <= 0)
            {
                path.AddRectangle(r);
                return;
            }

            path.StartFigure();
            path.AddArc(r.X, r.Y, 2 * rx, 2 * ry, 180, 90);
            path.AddArc(r.Right - 2 * rx, r.Y, 2 * rx, 2 * ry, 270, 90);
            path.AddArc(r.Right - 2 * rx, r.Bottom - 2 * ry, 2 * rx, 2 * ry, 0, 90);
            path.AddArc(r.X, r.Bottom - 2 * ry, 2 * rx, 2 * ry, 90, 90);
            path.CloseFigure();
        }

        // SVG path data: M L H V C S Q T A Z, absolute and relative.
        private static void AddPathData(GraphicsPath path, string d)
        {
            var tokens = Tokenize(d);
            int i = 0;
            char command = 'M';
            PointF current = PointF.Empty, start = PointF.Empty, lastControl = PointF.Empty;
            char previous = ' ';

            // Missing coordinates read as 0 instead of indexing past the end (truncated path data).
            float Next() => i < tokens.Count ? tokens[i++].Number : 0;
            bool HasNumber() => i < tokens.Count && !tokens[i].IsCommand;

            while (i < tokens.Count)
            {
                if (tokens[i].IsCommand)
                {
                    command = tokens[i++].Command;
                }

                bool relative = char.IsLower(command);
                PointF Abs(float x, float y) => relative ? new PointF(current.X + x, current.Y + y) : new PointF(x, y);

                switch (char.ToUpperInvariant(command))
                {
                    case 'M':
                        current = Abs(Next(), Next());
                        start = current;
                        path.StartFigure();
                        command = relative ? 'l' : 'L'; // following pairs are implicit line-tos
                        previous = 'M';
                        continue;
                    case 'L':
                        {
                            var p = Abs(Next(), Next());
                            path.AddLine(current, p);
                            current = p;
                            break;
                        }

                    case 'H':
                        {
                            float x = Next();
                            var p = new PointF(relative ? current.X + x : x, current.Y);
                            path.AddLine(current, p);
                            current = p;
                            break;
                        }

                    case 'V':
                        {
                            float y = Next();
                            var p = new PointF(current.X, relative ? current.Y + y : y);
                            path.AddLine(current, p);
                            current = p;
                            break;
                        }

                    case 'C':
                        {
                            var c1 = Abs(Next(), Next());
                            var c2 = Abs(Next(), Next());
                            var p = Abs(Next(), Next());
                            path.AddBezier(current, c1, c2, p);
                            lastControl = c2;
                            current = p;
                            break;
                        }

                    case 'S':
                        {
                            var c1 = "CS".IndexOf(char.ToUpperInvariant(previous)) >= 0
                                ? new PointF(2 * current.X - lastControl.X, 2 * current.Y - lastControl.Y)
                                : current;
                            var c2 = Abs(Next(), Next());
                            var p = Abs(Next(), Next());
                            path.AddBezier(current, c1, c2, p);
                            lastControl = c2;
                            current = p;
                            break;
                        }

                    case 'Q':
                    case 'T':
                        {
                            PointF q;
                            if (char.ToUpperInvariant(command) == 'Q')
                            {
                                q = Abs(Next(), Next());
                            }
                            else
                            {
                                q = "QT".IndexOf(char.ToUpperInvariant(previous)) >= 0
                                    ? new PointF(2 * current.X - lastControl.X, 2 * current.Y - lastControl.Y)
                                    : current;
                            }

                            var p = Abs(Next(), Next());
                            var c1 = new PointF(current.X + 2f / 3 * (q.X - current.X), current.Y + 2f / 3 * (q.Y - current.Y));
                            var c2 = new PointF(p.X + 2f / 3 * (q.X - p.X), p.Y + 2f / 3 * (q.Y - p.Y));
                            path.AddBezier(current, c1, c2, p);
                            lastControl = q;
                            current = p;
                            break;
                        }

                    case 'A':
                        {
                            float rx = Next(), ry = Next(), rotation = Next();
                            bool large = Next() != 0, sweep = Next() != 0;
                            var p = Abs(Next(), Next());
                            AddArc(path, current, p, rx, ry, rotation, large, sweep);
                            current = p;
                            break;
                        }

                    case 'Z':
                        path.CloseFigure();
                        current = start;
                        previous = 'Z';
                        if (HasNumber())
                        {
                            command = 'L';
                        }

                        continue;
                    default:
                        i++;
                        break;
                }

                previous = command;
            }
        }

        // Endpoint arc parameterization (SVG 1.1 F.6.5) converted to cubic Bezier segments of at most 90 degrees.
        private static void AddArc(GraphicsPath path, PointF p0, PointF p1, float rx, float ry, float angle, bool large, bool sweep)
        {
            if (rx == 0 || ry == 0 || (p0.X == p1.X && p0.Y == p1.Y))
            {
                path.AddLine(p0, p1);
                return;
            }

            double phi = angle * Math.PI / 180, cos = Math.Cos(phi), sin = Math.Sin(phi);
            double dx = (p0.X - p1.X) / 2.0, dy = (p0.Y - p1.Y) / 2.0;
            double x1 = cos * dx + sin * dy, y1 = -sin * dx + cos * dy;
            double arx = Math.Abs(rx), ary = Math.Abs(ry);
            double lambda = (x1 * x1) / (arx * arx) + (y1 * y1) / (ary * ary);
            if (lambda > 1)
            {
                arx *= Math.Sqrt(lambda);
                ary *= Math.Sqrt(lambda);
            }

            double num = arx * arx * ary * ary - arx * arx * y1 * y1 - ary * ary * x1 * x1;
            double den = arx * arx * y1 * y1 + ary * ary * x1 * x1;
            double coef = (large == sweep ? -1 : 1) * Math.Sqrt(Math.Max(0, num / den));
            double cx1 = coef * arx * y1 / ary, cy1 = -coef * ary * x1 / arx;
            double cx = cos * cx1 - sin * cy1 + (p0.X + p1.X) / 2.0, cy = sin * cx1 + cos * cy1 + (p0.Y + p1.Y) / 2.0;

            double theta1 = VectorAngle(1, 0, (x1 - cx1) / arx, (y1 - cy1) / ary);
            double delta = VectorAngle((x1 - cx1) / arx, (y1 - cy1) / ary, (-x1 - cx1) / arx, (-y1 - cy1) / ary);
            if (!sweep && delta > 0)
            {
                delta -= 2 * Math.PI;
            }
            else if (sweep && delta < 0)
            {
                delta += 2 * Math.PI;
            }

            int segments = (int)Math.Ceiling(Math.Abs(delta) / (Math.PI / 2));
            double step = delta / segments, t = 4.0 / 3 * Math.Tan(step / 4);
            PointF from = p0;
            for (int s = 0; s < segments; s++)
            {
                double a1 = theta1 + s * step, a2 = a1 + step;
                PointF Map(double ex, double ey) => new PointF((float)(cx + cos * ex * arx - sin * ey * ary), (float)(cy + sin * ex * arx + cos * ey * ary));
                var c1 = Map(Math.Cos(a1) - t * Math.Sin(a1), Math.Sin(a1) + t * Math.Cos(a1));
                var c2 = Map(Math.Cos(a2) + t * Math.Sin(a2), Math.Sin(a2) - t * Math.Cos(a2));
                var to = s == segments - 1 ? p1 : Map(Math.Cos(a2), Math.Sin(a2));
                path.AddBezier(from, c1, c2, to);
                from = to;
            }
        }

        private static double VectorAngle(double ux, double uy, double vx, double vy)
        {
            double a = Math.Atan2(uy, ux), b = Math.Atan2(vy, vx), d = b - a;
            while (d > Math.PI)
            {
                d -= 2 * Math.PI;
            }

            while (d <= -Math.PI)
            {
                d += 2 * Math.PI;
            }

            return d;
        }

        private struct Token
        {
            public bool IsCommand;
            public char Command;
            public float Number;
        }

        private static List<Token> Tokenize(string d)
        {
            var result = new List<Token>();
            int i = 0;
            while (i < d.Length)
            {
                char c = d[i];
                if (char.IsWhiteSpace(c) || c == ',')
                {
                    i++;
                    continue;
                }

                if (char.IsLetter(c) && c != 'e' && c != 'E')
                {
                    result.Add(new Token { IsCommand = true, Command = c });
                    i++;
                    continue;
                }

                int startIndex = i;
                bool dot = false;
                if (c == '-' || c == '+')
                {
                    i++;
                }

                while (i < d.Length)
                {
                    char ch = d[i];
                    if (char.IsDigit(ch))
                    {
                        i++;
                    }
                    else if (ch == '.' && !dot)
                    {
                        dot = true;
                        i++;
                    }
                    else if ((ch == 'e' || ch == 'E') && i + 1 < d.Length)
                    {
                        i++;
                        if (d[i] == '-' || d[i] == '+')
                        {
                            i++;
                        }
                    }
                    else
                    {
                        break;
                    }
                }

                if (i == startIndex)
                {
                    i++; // unknown character: skip
                    continue;
                }

                // Malformed numbers ("-", "1e", "1e99999") are skipped instead of throwing.
                if (float.TryParse(d.Substring(startIndex, i - startIndex), NumberStyles.Float, CultureInfo.InvariantCulture, out var number) && IsFinite(number))
                {
                    result.Add(new Token { Number = number });
                }
            }

            return result;
        }

        private static Color? ParseColor(string value, Color currentColor)
        {
            if (string.IsNullOrEmpty(value) || value == "none")
            {
                return null;
            }

            if (value == "currentColor")
            {
                return currentColor;
            }

            if (value[0] == '#')
            {
                var hex = value.Substring(1);
                if (hex.Length == 3)
                {
                    hex = string.Concat(hex[0], hex[0], hex[1], hex[1], hex[2], hex[2]);
                }

                if (hex.Length != 6 || !int.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var rgb))
                {
                    return null;
                }

                return Color.FromArgb(rgb | unchecked((int)0xFF000000));
            }

            return value == "white" ? Color.White : value == "black" ? Color.Black : currentColor;
        }

        private static string Attr(XmlElement e, string name)
        {
            var value = e.GetAttribute(name);
            return string.IsNullOrEmpty(value) ? null : value;
        }

        private static float Number(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return 0;
            }

            return float.TryParse(value.Replace("px", string.Empty), NumberStyles.Float, CultureInfo.InvariantCulture, out var number) && IsFinite(number)
                ? number
                : 0;
        }

        private static float[] Numbers(string value)
        {
            var list = new List<float>();
            foreach (var token in Tokenize(value))
            {
                if (!token.IsCommand)
                {
                    list.Add(token.Number);
                }
            }

            return list.ToArray();
        }
    }
}
