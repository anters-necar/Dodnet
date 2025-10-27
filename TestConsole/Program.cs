namespace TestConsole;

// Добавляем использование пространства имён,
// содержащего интересующий нас класс `Gost3411_2012_256`.
using CryptoPro.Security.Cryptography;
using CryptoPro.Security.Cryptography.Xml;
using CryptoPro.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
class Program
{
    static void Main(string[] args)
    {
        CreateHashExample();

        // Пример 2: Подписание XML документа
        SignXmlExample();
        // Создаём объект криптопровайдер для хэширования.
    }
    static void CreateHashExample()
    {
        using (var hash = Gost3411_2012_256.Create())
        {
            // Хэшируем произвольные данные
            byte[] data = System.Text.Encoding.UTF8.GetBytes("Hello, World!");
            var hashValue = hash.ComputeHash(data);
            
            Console.WriteLine($"Хэш GOST 34.11-2012: {Convert.ToHexString(hashValue)}");
        }
    }
    
    static void SignXmlExample()
    {
        try
        {
            // 1. Создаем или загружаем XML документ
            XmlDocument xmlDoc = new XmlDocument();
            xmlDoc.LoadXml(@"<?xml version=""1.0"" encoding=""utf-8""?>
                <root>
                    <data>Важные данные для подписи</data>
                </root>");

            // 2. Получаем сертификат из хранилища
            var store = new X509Store("My", StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            
            // Ищем сертификат с определенным субъектом
            var certificates = store.Certificates.Find(
                X509FindType.FindBySubjectName, 
                "Ваше_имя_сертификата", 
                false);
                
            if (certificates.Count == 0)
            {
                Console.WriteLine("Сертификат не найден!");
                return;
            }

            var certificate = certificates[0];
            var cpCertificate = new CpX509Certificate(certificate.GetRawCertData());

            // 3. Получаем приватный ключ из сертификата
            AsymmetricAlgorithm privateKey = certificate.PrivateKey;
            if (privateKey == null)
            {
                Console.WriteLine("Приватный ключ не доступен!");
                return;
            }

            // 4. Подписываем XML документ
            XmlDocument signedDoc = SignXmlFile(xmlDoc, privateKey, cpCertificate);
            
            // 5. Сохраняем подписанный документ
            signedDoc.Save("signed_document.xml");
            Console.WriteLine("XML документ успешно подписан!");
            
            store.Close();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Ошибка: {ex.Message}");
        }
    }
    static XmlDocument SignXmlFile(
        XmlDocument doc,
        AsymmetricAlgorithm Key,
        CpX509Certificate Certificate,
        string DigestMethod = CpSignedXml.XmlDsigGost3411_2012_256Url)
    {
        // Создаем объект SignedXml по XML документу.
        CpSignedXml signedXml = new CpSignedXml(doc);

        // Добавляем ключ в SignedXml документ.
        signedXml.SigningKey = Key;

        // Создаем ссылку на node для подписи.
        // При подписи всего документа проставляем "".
        CpReference reference = new CpReference();
        reference.Uri = "";

        // Явно проставляем алгоритм хэширования,
        // по умолчанию SHA1.
        reference.DigestMethod = DigestMethod;

        // Добавляем transform на подписываемые данные
        // для удаления вложенной подписи.
        CpXmlDsigEnvelopedSignatureTransform env =
            new CpXmlDsigEnvelopedSignatureTransform();
        reference.AddTransform(env);

        // Добавляем СМЭВ трансформ.
        signedXml.SafeCanonicalizationMethods.Add("urn://smev-gov-ru/xmldsig/transform");
        XmlDsigSmevTransform smev =
            new XmlDsigSmevTransform();
        reference.AddTransform(smev);

        // Добавляем transform для канонизации.
        CpXmlDsigC14NTransform c14 = new CpXmlDsigC14NTransform();
        reference.AddTransform(c14);

        // Добавляем ссылку на подписываемые данные
        signedXml.AddReference(reference);

        // Создаем объект KeyInfo.
        CpKeyInfo keyInfo = new CpKeyInfo();

        // Добавляем сертификат в KeyInfo
        keyInfo.AddClause(new CpKeyInfoX509Data(Certificate));

        // Добавляем KeyInfo в SignedXml.
        signedXml.KeyInfo = keyInfo;

        // Можно явно проставить алгоритм подписи: ГОСТ Р 34.10 2012 256
        // Если сертификат ключа подписи ГОСТ Р 34.10 2012 256
        // и алгоритм ключа подписи не задан, то будет использован
        // XmlDsigGost3410_2012_256Url
        // signedXml.SignedInfo.SignatureMethod =
        //     CPSignedXml.XmlDsigGost3410_2012_256Url;

        // Вычисляем подпись.
        signedXml.ComputeSignature();

        // Получаем XML представление подписи и сохраняем его
        // в отдельном node.
        XmlElement xmlDigitalSignature = signedXml.GetXml();

        // Добавляем node подписи в XML документ.
        doc.DocumentElement.AppendChild(doc.ImportNode(
            xmlDigitalSignature, true));

        // При наличии стартовой XML декларации ее удаляем
        // (во избежание повторного сохранения)
        if (doc.FirstChild is XmlDeclaration)
        {
            doc.RemoveChild(doc.FirstChild);
        }

        return doc;
    }
}